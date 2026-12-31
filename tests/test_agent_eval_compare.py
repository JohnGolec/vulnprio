"""Recording what local models really do, the new metrics, and eval-agent --compare."""

from __future__ import annotations

import asyncio
import json
import logging
import shutil
import time
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from tests.test_agent_eval import REAL, EvalModel, make_eval_dir
from tests.test_agent_graph import research_then_finish
from vulnprio.agent.evaluation import (
    COMPARISON_FILE,
    EvalReport,
    ModelRecording,
    RecordedStep,
    RecordingModel,
    RunInfo,
    compare_recordings,
    load_recording,
    recording_path,
    recording_stem,
    replay_differences,
    results_path,
    run_details,
    run_eval,
    save_recording,
)
from vulnprio.agent.models import AgentSource, FallbackCause
from vulnprio.agent.protocol import (
    AgentOutputError,
    AgentView,
    OutputErrorKind,
    PlanDecision,
    ToolRequest,
    Usage,
)
from vulnprio.cli import app
from vulnprio.config import AgentConfig, Config, Provider
from vulnprio.ollama_client import ModelInfo

LOG4SHELL = "CVE-2021-44228"
REQUESTS = "CVE-2026-25645"
FAST_TIMEOUT = Config(agent=AgentConfig(timeout_seconds=0.3))
INFO = ModelInfo(server_version="0.30.0", digest="sha256:" + "cd" * 32, quantization="Q4_K_M")


class NamedModel(EvalModel):
    def __init__(self, name: str, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.model = name


class CountingModel(NamedModel):
    """Reports token counts like a real model does."""

    def __init__(self, name: str) -> None:
        super().__init__(name)
        self.last_usage: Usage | None = None

    async def plan(self, view: AgentView) -> PlanDecision:
        self.last_usage = Usage(input_tokens=1000, output_tokens=20)
        return await super().plan(view)

    async def assess(self, view: AgentView) -> str:
        self.last_usage = Usage(input_tokens=2000, output_tokens=100)
        return await super().assess(view)


class Unreliable(NamedModel):
    """Log4Shell: hangs on its second plan call (a per-finding timeout).
    The requests CVE: a tool call the server could not parse."""

    async def plan(self, view: AgentView) -> PlanDecision:
        cve = view.finding["cve_id"]
        if cve == LOG4SHELL and len(view.transcript) == 1:
            await asyncio.sleep(30)
        if cve == REQUESTS:
            raise AgentOutputError(
                "Ollama could not parse the model's tool call",
                OutputErrorKind.TOOL_CALL_UNPARSABLE,
            )
        return await super().plan(view)


class Sloppy(NamedModel):
    """An unknown tool and bad arguments before researching; unknown for every finding."""

    async def plan(self, view: AgentView) -> PlanDecision:
        bad = [
            ToolRequest("c1", "run_shell", {"cmd": "id"}),
            ToolRequest("c2", "fetch_nvd", {"x": 1}),
        ]
        if len(view.transcript) < len(bad):
            return bad[len(view.transcript)]
        shifted = AgentView(view.finding, view.transcript[len(bad) :], view.max_steps)
        return await research_then_finish(shifted)

    async def assess(self, view: AgentView) -> str:
        return json.dumps(
            {
                "cve_id": view.finding["cve_id"],
                "exploit_maturity": "unknown",
                "evidence": [],
                "confidence": "low",
            }
        )


def live(
    directory: Path, model: EvalModel, config: Config | None = None, **kwargs: Any
) -> tuple[EvalReport, ModelRecording]:
    report, recording = asyncio.run(
        run_eval(directory, config or Config(), model_name=model.model, live_model=model, **kwargs)
    )
    assert recording is not None
    return report, recording


def replay(directory: Path, recording: ModelRecording, config: Config | None = None) -> EvalReport:
    report, _ = asyncio.run(
        run_eval(directory, config or Config(), model_name=recording.model, recording=recording)
    )
    return report


def save(directory: Path, model: EvalModel, config: Config | None = None) -> Path:
    _, recording = live(directory, model, config)
    path = recording_path(directory, model.model)
    save_recording(recording, path)
    return path


def compare(directory: Path) -> Any:
    return CliRunner().invoke(app, ["eval-agent", "--cases", str(directory), "--compare"])


# --- Old recordings -------------------------------------------------------------------------


def test_the_committed_claude_recording_loads_and_its_results_do_not_change() -> None:
    recording = load_recording(recording_path(REAL, "claude-opus-5-5"))
    assert recording.run == RunInfo()  # recorded before run details existed
    assert all(s.usage is None and s.seconds is None for c in recording.cases.values() for s in c)
    report = replay(REAL, recording)
    assert report.mismatches == ()
    assert not report.prompts_changed
    committed = (REAL / "results" / "claude-opus-5-5.md").read_text().splitlines()
    rows = [line for line in committed if line.startswith("| ") and "---" not in line][1:]
    expected = [tuple(c.strip() for c in row.strip("|").split(" | ")) for row in rows]
    assert [tuple(c.strip() for c in row) for row in report.case_rows()] == expected
    assert (report.precision, report.recall, report.fell_back) == (1.0, 1.0, 0)
    assert (report.input_tokens, report.output_tokens, report.median_seconds) == (None,) * 3


# --- Recording timeouts and unusable output --------------------------------------------------


def test_timeouts_and_bad_output_are_recorded_and_replay_the_same(tmp_path: Path) -> None:
    directory = make_eval_dir(tmp_path)
    live_report, recording = live(directory, Unreliable("local:7b"), FAST_TIMEOUT)
    results = {o.case.cve: o.result for o in live_report.outcomes}
    assert results[LOG4SHELL].cause is FallbackCause.TIMEOUT
    assert results[LOG4SHELL].note == "timed out after 0.3s"
    assert results[REQUESTS].cause is FallbackCause.BAD_OUTPUT
    assert results[REQUESTS].note == (
        "unusable model output: Ollama could not parse the model's tool call"
    )
    assert recording.errors() == []  # nothing blocks saving
    assert recording.cases[LOG4SHELL][-1].reply == {"timeout": True}
    assert recording.cases[LOG4SHELL][-1].kind == "plan"
    assert recording.cases[REQUESTS][0].reply == {
        "output_error": "Ollama could not parse the model's tool call",
        "kind": "tool_call_unparsable",
    }
    assert recording.run.finding_timeout_seconds == 0.3

    # Saved and loaded again, the replay is immediate and identical, even with the
    # default 60-second timeout in the config.
    path = tmp_path / "local.json"
    save_recording(recording, path)
    started = time.monotonic()
    replayed = replay(directory, load_recording(path))
    assert time.monotonic() - started < 0.3
    assert replayed.mismatches == ()
    assert [o.result for o in replayed.outcomes] == [o.result for o in live_report.outcomes]
    assert asyncio.run(replay_differences(directory, Config(), recording, live_report)) == []
    assert replayed.fell_back_by_cause == {
        "timeout": 1,
        "step_limit": 0,
        "bad_output": 1,
        "rejected_twice": 0,
        "other": 0,
    }
    assert replayed.invalid_tool_calls == 1  # the unparsable tool call


def test_a_timeout_between_model_calls_is_marked_and_replayed(tmp_path: Path) -> None:
    directory = make_eval_dir(tmp_path)
    _, recording = live(directory, NamedModel("m"))
    steps = recording.cases[LOG4SHELL]
    # As if the time ran out while the first tool ran: one plan call, then the marker.
    recorder = RecordingModel(NamedModel("m"))
    recorder.steps = {**recording.cases, LOG4SHELL: steps[:1]}
    recorder.mark_timeouts([LOG4SHELL])
    recorder.mark_timeouts([LOG4SHELL])  # idempotent
    marked = recorder.recording(RunInfo(finding_timeout_seconds=60))
    assert marked.cases[LOG4SHELL][1:] == [
        RecordedStep(kind="timeout", view_sha256="", reply={"timeout": True})
    ]
    (result, _) = (o.result for o in replay(directory, marked).outcomes)
    assert (result.cause, result.note, result.steps) == (
        FallbackCause.TIMEOUT,
        "timed out after 60s",
        1,
    )


def test_replay_differences_name_the_changed_cases(tmp_path: Path) -> None:
    directory = make_eval_dir(tmp_path)
    _, recording = live(directory, NamedModel("m"))
    other_report, _ = live(directory, Sloppy("m"))
    assert asyncio.run(replay_differences(directory, Config(), recording, other_report)) == [
        "log4shell: the replay gave a different result",
        "requests-25645: the replay gave a different result",
    ]


def test_cli_saves_a_live_recording_with_bad_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class LocalUnreliable(Unreliable):
        info = INFO

        async def preflight(self) -> None:
            return None

    monkeypatch.setattr(
        "vulnprio.agent.ollama.OllamaAgentModel", lambda *_a, **_k: LocalUnreliable("qwen3.5:9b")
    )
    directory = make_eval_dir(tmp_path)
    config = tmp_path / "c.toml"
    config.write_text("[ollama]\nfinding_timeout_seconds = 0.3\n")
    args = ["eval-agent", "--cases", str(directory), "--live", "--provider", "ollama"]
    args += ["--model", "qwen3.5:9b", "--hardware", "Test box, 16 GB", "--config", str(config)]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 1, result.output  # no exploit found: the gate fails, as before
    saved = load_recording(directory / "recordings" / "qwen3.5_3a9b.json")
    assert saved.run == RunInfo(
        provider=Provider.OLLAMA,
        finding_timeout_seconds=0.3,
        ollama_version="0.30.0",
        model_digest=INFO.digest,
        quantization="Q4_K_M",
        num_ctx=32768,
        think=None,
        temperature=0.0,
        seed=42,
        hardware="Test box, 16 GB",
    )
    assert results_path(directory, "qwen3.5:9b").name == "qwen3.5_3a9b.md"
    assert "Run: provider ollama; Ollama 0.30.0;" in result.output
    assert "think model default" in result.output


def test_cli_does_not_save_a_recording_that_replays_differently(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def differs(*_args: Any) -> list[str]:
        return ["log4shell: the replay gave a different result"]

    monkeypatch.setattr("vulnprio.agent.evaluation.replay_differences", differs)
    monkeypatch.setenv("VULNPRIO_PROVIDER", "ollama")
    monkeypatch.setenv("VULNPRIO_OLLAMA_MODEL", "gpt-oss:20b")

    class Local(NamedModel):
        async def preflight(self) -> None:
            return None

    monkeypatch.setattr(
        "vulnprio.agent.ollama.OllamaAgentModel", lambda *_a, **_k: Local("gpt-oss:20b")
    )
    directory = make_eval_dir(tmp_path)
    result = CliRunner().invoke(app, ["eval-agent", "--cases", str(directory), "--live"])
    assert result.exit_code == 2
    assert "does not replay to the same results (1; first: log4shell" in result.output
    assert not (directory / "recordings").exists()


def test_hardware_needs_live(tmp_path: Path) -> None:
    args = ["eval-agent", "--cases", str(make_eval_dir(tmp_path)), "--hardware", "x"]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 2
    assert "--hardware is only used with --live" in result.output


# --- Metrics --------------------------------------------------------------------------------


def test_token_counts_and_seconds_come_from_the_run(tmp_path: Path) -> None:
    directory = make_eval_dir(tmp_path)
    report, recording = live(directory, CountingModel("m"))
    # Each case: three plan calls and one assess call.
    assert report.input_tokens == 2 * (3 * 1000 + 2000)
    assert report.output_tokens == 2 * (3 * 20 + 100)
    assert report.median_seconds is not None
    assert all(s.seconds is not None for c in recording.cases.values() for s in c)
    replayed = replay(directory, recording)
    assert (replayed.input_tokens, replayed.median_seconds) == (
        report.input_tokens,
        report.median_seconds,
    )
    assert "Tokens (the API's counts): 10,000 input, 320 output." in "\n".join(
        replayed.summary_lines()
    )


def test_invalid_tool_calls_are_counted(tmp_path: Path) -> None:
    directory = make_eval_dir(tmp_path)
    report, _ = live(directory, Sloppy("m"))
    assert report.invalid_tool_calls == 4  # an unknown tool and bad arguments, per case
    assert report.median_tool_calls == 4
    assert all(o.result.source is AgentSource.AGENT for o in report.outcomes)
    assert "| 4 | 2 | n/a | n/a |" in report.to_markdown()


def test_step_limit_and_rejected_twice_are_causes(tmp_path: Path) -> None:
    class Rejected(NamedModel):
        async def assess(self, view: AgentView) -> str:
            return "not json"

    directory = make_eval_dir(tmp_path)
    report, _ = live(directory, Rejected("m"))
    assert report.fell_back_by_cause["rejected_twice"] == 2
    report, _ = live(directory, Sloppy("m"), Config(agent=AgentConfig(max_steps=2)))
    assert report.fell_back_by_cause["step_limit"] == 2


# --- File names -----------------------------------------------------------------------------


def test_recording_file_names() -> None:
    assert recording_stem("claude-opus-5-5") == "claude-opus-5-5"  # the committed file
    assert recording_stem("gpt-oss:20b") == "gpt-oss_3a20b"
    assert recording_stem("qwen3.5:9b") == "qwen3.5_3a9b"
    assert recording_stem("hf.co/u/M:Q4") == "hf.co_2fu_2f_4d_3a_514"
    assert recording_stem(".hidden") == "_2ehidden"
    names = ["a:b", "a_b", "a_3ab", "A:b", "a/b", "a b", "a:B"]
    assert len({recording_stem(n).lower() for n in names}) == len(names)


# --- eval-agent --compare --------------------------------------------------------------------


def test_compare_two_models(tmp_path: Path) -> None:
    directory = make_eval_dir(tmp_path)
    save(directory, CountingModel("gpt-oss:20b"))
    save(directory, Sloppy("qwen3.5:9b"))  # weaker: never finds an exploit
    result = compare(directory)
    assert result.exit_code == 0, result.output  # a weak model does not fail --compare
    written = (directory / "results" / COMPARISON_FILE).read_text()
    assert written in result.output
    rows = [
        line
        for line in written.splitlines()
        if line.startswith("| gpt-oss") or line.startswith("| qwen")
    ]
    assert len(rows) == 4  # the score table and the runs table
    assert rows[0].startswith("| gpt-oss:20b | anthropic | ")
    assert "| 1.00 (1/1) | 1.00 (1/1) |" in rows[0]
    assert "| 10,000 | 320 |" in rows[0]
    assert "| n/a | 0.00 (0/1) |" in rows[1]  # no exploit predictions: precision n/a
    assert "| 4 | 0 (0/0/0/0/0) | 4 | n/a | n/a |" in rows[1]  # tokens n/a, not 0
    assert "## Cases where the models disagree" in written
    assert "| log4shell | exploited | weaponized | unknown |" in written
    assert "| requests-25645 | none | none_found | unknown |" in written


def test_compare_with_a_stale_recording_exits_2(tmp_path: Path) -> None:
    directory = make_eval_dir(tmp_path)
    save(directory, NamedModel("gpt-oss:20b"))
    stale = save(directory, NamedModel("qwen3.5:9b"))
    data = json.loads(stale.read_text())
    data["cases"][LOG4SHELL][1]["view_sha256"] = "0" * 64
    stale.write_text(json.dumps(data))
    result = compare(directory)
    assert result.exit_code == 2
    assert "qwen3.5_3a9b.json is stale: 1 model calls saw different inputs" in result.output
    assert "--provider anthropic --model qwen3.5:9b" in result.output
    written = (directory / "results" / COMPARISON_FILE).read_text()
    assert "| gpt-oss:20b |" in written
    assert "## Not compared" in written
    assert "Only one model has a recording." in written


def test_compare_with_an_invalid_recording_exits_2(tmp_path: Path) -> None:
    directory = make_eval_dir(tmp_path)
    save(directory, NamedModel("gpt-oss:20b"))
    (directory / "recordings" / "broken.json").write_text("{")
    result = compare(directory)
    assert result.exit_code == 2
    assert "invalid recording" in result.output


def test_compare_includes_old_recordings_with_missing_metrics(tmp_path: Path) -> None:
    directory = tmp_path / "eval"
    shutil.copytree(REAL, directory, ignore=shutil.ignore_patterns("results", "recordings"))
    (directory / "recordings").mkdir()
    shutil.copy(recording_path(REAL, "claude-opus-5-5"), directory / "recordings")
    comparison = asyncio.run(compare_recordings(directory, Config()))
    assert comparison.errors == ()
    (claude,) = comparison.reports
    assert claude.model == "claude-opus-5-5"
    text = comparison.to_markdown()
    assert "| claude-opus-5-5 | anthropic | 2026-12-12 | 1.00 (10/10) | 1.00 (10/10) |" in text
    assert "| n/a | n/a | n/a |  |" in text  # tokens and seconds were never recorded
    assert "| claude-opus-5-5 | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a |" in text


@pytest.mark.parametrize(
    "extra",
    [["--live"], ["--model", "x"], ["--provider", "ollama"], ["--hardware", "x"]],
)
def test_compare_cannot_be_combined(tmp_path: Path, extra: list[str]) -> None:
    args = ["eval-agent", "--cases", str(make_eval_dir(tmp_path)), "--compare", *extra]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 2
    assert f"--compare cannot be combined with {extra[0]}" in result.output


def test_compare_without_recordings_exits_2(tmp_path: Path) -> None:
    result = compare(make_eval_dir(tmp_path))
    assert result.exit_code == 2
    assert "no recordings in" in result.output


@pytest.mark.parametrize(
    ("digest", "shown"),
    [
        ("f38aa0c53da5" + "ab" * 26, "f38aa0c53da5"),  # /api/tags gives the bare hex
        ("sha256:f38aa0c53da5" + "ab" * 26, "sha256:f38aa0c53da5"),
        ("not-a-digest", "not-a-digest"),
    ],
)
def test_digests_are_shortened(digest: str, shown: str) -> None:
    details = dict(run_details(RunInfo(provider=Provider.OLLAMA, model_digest=digest)))
    assert details["digest"] == shown


def test_the_replay_check_does_not_repeat_the_warnings(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    directory = make_eval_dir(tmp_path)
    live_report, recording = live(directory, Unreliable("local:7b"), FAST_TIMEOUT)
    caplog.clear()
    caplog.set_level(logging.INFO)
    assert asyncio.run(replay_differences(directory, FAST_TIMEOUT, recording, live_report)) == []
    assert "vulnprio.agent.runner" not in {r.name for r in caplog.records}
    assert logging.getLogger("vulnprio.agent.runner").level == logging.NOTSET  # restored
