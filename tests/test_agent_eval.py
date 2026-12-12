"""The eval-agent harness: recording, replay, scoring and the precision gate (offline)."""

from __future__ import annotations

import asyncio
import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tests.test_agent_graph import ScriptedModel, assessment, research_then_finish
from tests.test_anthropic_client import FAKE_KEY
from vulnprio.agent.evaluation import (
    DEFAULT_DIR,
    EvalReport,
    ModelRecording,
    load_cases,
    load_recording,
    recording_path,
    run_eval,
    save_recording,
)
from vulnprio.agent.models import IssueKind
from vulnprio.agent.protocol import AgentModelError, AgentView, PlanDecision
from vulnprio.cli import app
from vulnprio.config import AgentConfig, Config

REPO = Path(__file__).resolve().parent.parent
REAL = REPO / DEFAULT_DIR
MODEL = "eval-test-model"


class EvalModel(ScriptedModel):
    """Researches each case, then answers from what it saw."""

    model = MODEL

    def __init__(self, *, first_assess_invalid: bool = False) -> None:
        super().__init__()
        self.first_assess_invalid = first_assess_invalid
        self.assessed: set[str] = set()

    async def plan(self, view: AgentView) -> PlanDecision:
        return await research_then_finish(view)

    async def assess(self, view: AgentView) -> str:
        cve = str(view.finding["cve_id"])
        if self.first_assess_invalid and cve not in self.assessed:
            self.assessed.add(cve)
            return "not json"
        if view.finding["kev"]["status"] == "present":
            return assessment(key=cve)
        nvd = next(t.result for t in view.transcript if t.tool == "fetch_nvd")
        if "Exploit" in nvd:
            page = f"https://nvd.nist.gov/vuln/detail/{cve}"
            evidence = [{"url": page, "summary": "NVD tags an exploit reference."}]
            return assessment(key=cve, maturity="poc_public", evidence=evidence)
        return assessment(key=cve, maturity="none_found", confidence="medium")

    async def aclose(self) -> None:
        return None


def make_eval_dir(tmp_path: Path, ids: tuple[str, ...] = ("log4shell", "requests-25645")) -> Path:
    """A small eval directory built from the committed cases and fixtures."""
    directory = tmp_path / "eval"
    (directory / "fixtures").mkdir(parents=True)
    cases = json.loads((REAL / "cases.json").read_text())
    cases["cases"] = [c for c in cases["cases"] if c["id"] in ids]
    (directory / "cases.json").write_text(json.dumps(cases))
    for case_id in ids:
        shutil.copy(REAL / "fixtures" / f"{case_id}.json", directory / "fixtures")
    return directory


def evaluate(
    directory: Path,
    *,
    live: ScriptedModel | None = None,
    config: Config | None = None,
) -> tuple[EvalReport, ModelRecording | None]:
    return asyncio.run(run_eval(directory, config or Config(), model_name=MODEL, live_model=live))


def record(directory: Path, model: ScriptedModel | None = None) -> EvalReport:
    report, recording = evaluate(directory, live=model or EvalModel())
    assert recording is not None
    save_recording(recording, recording_path(directory, MODEL))
    return report


# --- The committed eval set -------------------------------------------------------------------


def test_committed_cases_load_and_are_balanced() -> None:
    cases = load_cases(REAL)
    assert len(cases) == 20
    assert sum(1 for c in cases if c.case.expected == "exploited") == 10
    # Every "exploited" case is in KEV, every "none" case is not (checked when recorded).
    for c in cases:
        assert (c.fixture.kev is not None) is (c.case.expected == "exploited"), c.case.id
    assert len({c.case.cve for c in cases}) == 20


# --- Recording and replay ---------------------------------------------------------------------


def test_record_then_replay_gives_the_same_result(tmp_path: Path) -> None:
    directory = make_eval_dir(tmp_path)
    live = record(directory)
    replayed, recording = evaluate(directory)
    assert recording is None
    assert [o.result for o in replayed.outcomes] == [o.result for o in live.outcomes]
    assert replayed.mismatches == ()
    assert replayed.precision == 1.0
    assert replayed.recall == 1.0
    assert replayed.exit_code() == 0
    saved = load_recording(recording_path(directory, MODEL))
    assert saved.model == MODEL
    assert set(saved.cases) == {"CVE-2021-44228", "CVE-2026-25645"}


def test_replay_never_touches_the_network(tmp_path: Path) -> None:
    # conftest blocks sockets: a real request would raise instead of scoring.
    directory = make_eval_dir(tmp_path)
    record(directory)
    report, _ = evaluate(directory)
    assert report.unrecorded == ()
    assert all(o.result.source.value == "agent" for o in report.outcomes)


def test_changed_fixtures_make_the_recording_stale(tmp_path: Path) -> None:
    directory = make_eval_dir(tmp_path)
    record(directory)
    path = directory / "fixtures" / "log4shell.json"
    fixture = json.loads(path.read_text())
    fixture["nvd"]["vulnerabilities"][0]["cve"]["references"].pop()
    path.write_text(json.dumps(fixture))
    report, _ = evaluate(directory)
    assert report.mismatches
    assert "CVE-2021-44228: plan call 3 saw different inputs" in report.mismatches[0]
    assert report.exit_code() == 2
    assert "re-record with --live" in report.to_text()


def test_changed_prompts_are_noted_but_still_scored(tmp_path: Path) -> None:
    directory = make_eval_dir(tmp_path)
    record(directory)
    path = recording_path(directory, MODEL)
    data = json.loads(path.read_text())
    data["prompts_sha256"] = "0" * 64
    path.write_text(json.dumps(data))
    report, _ = evaluate(directory)
    assert report.prompts_changed
    assert report.exit_code() == 0
    assert "the prompts changed since this recording" in report.to_text()


def test_missing_recording_is_an_error(tmp_path: Path) -> None:
    from vulnprio.agent.evaluation import EvalError

    with pytest.raises(EvalError, match="no recording at"):
        evaluate(make_eval_dir(tmp_path))


# --- Scoring and the gate ---------------------------------------------------------------------


def test_false_positive_lowers_precision_and_fails_the_gate(tmp_path: Path) -> None:
    directory = make_eval_dir(tmp_path)
    # Give the "none" case an NVD reference tagged Exploit: the model now (validly) answers
    # poc_public, which the ground truth counts as a false positive.
    path = directory / "fixtures" / "requests-25645.json"
    fixture = json.loads(path.read_text())
    fixture["nvd"]["vulnerabilities"][0]["cve"]["references"][0]["tags"] = ["Exploit"]
    path.write_text(json.dumps(fixture))
    report = record(directory)
    assert (report.tp, report.fp, report.fn) == (1, 1, 0)
    assert report.precision == 0.5
    assert report.exit_code() == 1
    assert "Exploit found: precision 0.50 (1/2), recall 1.00 (1/1)." in report.to_text()
    assert "Threshold: precision >= 0.8: FAIL." in report.to_text()


def test_threshold_comes_from_config(tmp_path: Path) -> None:
    directory = make_eval_dir(tmp_path)
    path = directory / "fixtures" / "requests-25645.json"
    fixture = json.loads(path.read_text())
    fixture["nvd"]["vulnerabilities"][0]["cve"]["references"][0]["tags"] = ["Exploit"]
    path.write_text(json.dumps(fixture))
    record(directory)
    lenient = Config(agent=AgentConfig(eval_min_precision=0.5))
    report, _ = evaluate(directory, config=lenient)
    assert report.exit_code() == 0


def test_no_exploit_predictions_fails_the_gate(tmp_path: Path) -> None:
    class Silent(EvalModel):
        async def assess(self, view: AgentView) -> str:
            return assessment(key=str(view.finding["cve_id"]), maturity="unknown", confidence="low")

    report = record(make_eval_dir(tmp_path), Silent())
    assert report.precision is None
    assert report.recall == 0.0
    assert report.exit_code() == 1
    assert "precision n/a (no exploit predictions)" in report.to_text()


def test_rejected_assessments_are_counted(tmp_path: Path) -> None:
    report = record(make_eval_dir(tmp_path), EvalModel(first_assess_invalid=True))
    assert report.rejected_cases == 2  # each case's first assessment was invalid JSON
    assert report.issues_by_kind[IssueKind.SCHEMA.value] == 2
    assert report.fell_back == 0  # the retries passed
    assert "Rejected assessments: 2 of 2 cases (100%) had one or more (2 schema" in report.to_text()


def test_markdown_results(tmp_path: Path) -> None:
    report = record(make_eval_dir(tmp_path))
    text = report.to_markdown()
    assert text.startswith("# Agent eval results")
    assert "| log4shell | exploited | weaponized | high | pass |" in text
    assert "| requests-25645 | none | none_found | medium | pass |" in text


# --- CLI --------------------------------------------------------------------------------------


def test_cli_replays_and_exits_by_the_gate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    directory = make_eval_dir(tmp_path)
    record(directory)
    monkeypatch.setenv("VULNPRIO_MODEL", MODEL)
    result = CliRunner().invoke(app, ["eval-agent", "--cases", str(directory)])
    assert result.exit_code == 0, result.output
    assert "Threshold: precision >= 0.8: PASS." in result.output


def test_cli_live_records_and_writes_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = make_eval_dir(tmp_path)
    monkeypatch.setenv("VULNPRIO_MODEL", MODEL)
    monkeypatch.setenv("ANTHROPIC_API_KEY", FAKE_KEY)
    monkeypatch.setattr("vulnprio.agent.claude.ClaudeAgentModel", lambda *_a, **_k: EvalModel())
    result = CliRunner().invoke(app, ["eval-agent", "--cases", str(directory), "--live"])
    assert result.exit_code == 0, result.output
    assert recording_path(directory, MODEL).is_file()
    assert (directory / "results" / f"{MODEL}.md").read_text().startswith("# Agent eval results")


def test_cli_live_does_not_save_a_recording_with_failed_calls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Failing(EvalModel):
        async def assess(self, view: AgentView) -> str:
            raise AgentModelError("API error (HTTP 400): invalid request")

    directory = make_eval_dir(tmp_path)
    monkeypatch.setenv("VULNPRIO_MODEL", MODEL)
    monkeypatch.setenv("ANTHROPIC_API_KEY", FAKE_KEY)
    monkeypatch.setattr("vulnprio.agent.claude.ClaudeAgentModel", lambda *_a, **_k: Failing())
    result = CliRunner().invoke(app, ["eval-agent", "--cases", str(directory), "--live"])
    assert result.exit_code == 2
    assert "2 model call(s) failed, so the recording was not saved" in result.output
    assert "(first: CVE-2021-44228: API error (HTTP 400): invalid request)" in result.output
    assert not recording_path(directory, MODEL).exists()
    assert not (directory / "results").exists()


def test_cli_live_needs_a_key(tmp_path: Path) -> None:
    result = CliRunner().invoke(
        app, ["eval-agent", "--cases", str(make_eval_dir(tmp_path)), "--live"]
    )
    assert result.exit_code == 2
    assert "--live needs ANTHROPIC_API_KEY" in result.output


def test_cli_missing_recording_is_exit_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VULNPRIO_MODEL", MODEL)
    result = CliRunner().invoke(app, ["eval-agent", "--cases", str(make_eval_dir(tmp_path))])
    assert result.exit_code == 2
    assert "record one with: vulnprio eval-agent --live" in result.output
