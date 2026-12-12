"""--agent end to end: CLI flags, pipeline, report fields, rendering and exit codes."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import respx
from typer.testing import CliRunner

from tests.agent_helpers import nvd_handler
from tests.enrich_helpers import mock_sources
from tests.osv_helpers import mock_osv
from tests.report_helpers import ALL_PURLS, HOSTILE_TEXT, hostile_report, write_bom
from tests.test_agent_graph import KEV_EVIDENCE, ScriptedModel, assessment, research_then_finish
from tests.test_anthropic_client import FAKE_KEY
from tests.test_cli import ANSI_ESCAPE
from vulnprio.agent.models import (
    AgentResult,
    AgentSource,
    Confidence,
    Evidence,
    ExploitAssessment,
    ExploitMaturity,
    fallback,
)
from vulnprio.agent.protocol import AgentView, PlanDecision
from vulnprio.cli import app
from vulnprio.config import CacheConfig, Config, HTTPConfig
from vulnprio.explain import LLMError
from vulnprio.parsers.common import InputFormat, ParseResult
from vulnprio.pipeline import ScanOptions, scan
from vulnprio.report import render_html, render_json, render_markdown
from vulnprio.report.markdown import md
from vulnprio.report.model import (
    Report,
    ReportAgentSummary,
    build_report,
    exploit_from_result,
    report_exit_code,
)
from vulnprio.sources.nvd import NVD_API

KEV_URL = KEV_EVIDENCE[0]["url"]


class OfflineLLM:
    """Stands in for the explanation LLM: always unavailable, so templates are used fast."""

    model = "offline"

    def __init__(self, *_args: Any, **_kwargs: Any) -> None:
        pass

    async def complete(self, system: str, user: str) -> Any:
        raise LLMError("offline")

    async def aclose(self) -> None:
        return None


class KevAwareModel(ScriptedModel):
    """Researches, then answers weaponized for KEV findings and unknown otherwise."""

    closed = False

    async def plan(self, view: AgentView) -> PlanDecision:
        self.plan_views.append(view)
        return await research_then_finish(view)

    async def assess(self, view: AgentView) -> str:
        self.assess_views.append(view)
        key = view.finding["cve_id"]
        if view.finding["kev"]["status"] == "present":
            return assessment(key=key)
        return assessment(key=key, maturity="unknown", confidence="low")

    async def aclose(self) -> None:
        self.closed = True


def run_scan(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    options: ScanOptions,
    *,
    model: ScriptedModel | None = None,
    key: bool = True,
) -> Report:
    if key:
        monkeypatch.setenv("ANTHROPIC_API_KEY", FAKE_KEY)
    monkeypatch.setattr("vulnprio.pipeline.AnthropicLLM", OfflineLLM)
    agent_model = model or KevAwareModel()
    monkeypatch.setattr("vulnprio.agent.claude.ClaudeAgentModel", lambda *_a, **_k: agent_model)
    tmp_path.mkdir(parents=True, exist_ok=True)
    bom = write_bom(tmp_path / "bom.json", ALL_PURLS)
    config = Config(
        cache=CacheConfig(dir=tmp_path / "cache"),
        http=HTTPConfig(max_retries=0, backoff_base_seconds=0),
    )
    with respx.mock(assert_all_called=False) as router:
        mock_osv(router)
        mock_sources(router)
        router.get(NVD_API).mock(side_effect=nvd_handler)
        return asyncio.run(scan(bom, config, options))


def ranking(report: Report) -> list[tuple[int, int, str, str, str]]:
    return [
        (f.rank, f.tier, f.rule, f.package, f.advisory_id)
        for f in [*report.top_findings, *report.other_findings]
    ]


# --- Pipeline -------------------------------------------------------------------------------


def test_agent_labels_top_findings_without_changing_the_ranking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plain = run_scan(tmp_path / "a", monkeypatch, ScanOptions(top=3))
    model = KevAwareModel()
    with_agent = run_scan(tmp_path / "b", monkeypatch, ScanOptions(top=3, agent=True), model=model)

    assert ranking(with_agent) == ranking(plain)
    assert report_exit_code(with_agent) == report_exit_code(plain) == 1  # log4j is in KEV
    assert [t.count for t in with_agent.summary.tiers] == [t.count for t in plain.summary.tiers]
    assert all(f.exploit is not None for f in with_agent.top_findings)
    assert all(f.exploit is None for f in with_agent.other_findings)  # top N only
    assert all(f.exploit is None for f in plain.top_findings)
    assert plain.summary.agent is None
    assert model.closed

    log4j = next(f for f in with_agent.top_findings if f.cve_id == "CVE-2021-44228")
    assert log4j.exploit is not None
    assert log4j.exploit.exploit_maturity == "weaponized"
    assert log4j.exploit.source == "agent"
    assert [e.url for e in log4j.exploit.evidence] == [KEV_URL]

    agent = with_agent.summary.agent
    assert agent is not None
    assert agent.ran
    assert agent.researched == 3
    assert agent.max_steps == 8
    assert agent.failed == 0
    assert sum(agent.by_label.values()) == 3


def test_max_steps_option_reaches_the_agent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = run_scan(tmp_path, monkeypatch, ScanOptions(top=1, agent=True, agent_max_steps=1))
    assert report.summary.agent is not None
    assert report.summary.agent.max_steps == 1
    (finding,) = report.top_findings
    assert finding.exploit is not None
    # research_then_finish wants two tool calls, so a limit of one gives "unknown".
    assert finding.exploit.source == "fallback"
    assert finding.exploit.note == "step limit reached (1 tool calls)"


@pytest.mark.parametrize(
    ("options", "key", "note"),
    [
        (ScanOptions(top=2, agent=True, use_llm=False), True, "--agent is ignored with --no-llm"),
        (ScanOptions(top=2, agent=True), False, "ANTHROPIC_API_KEY is not set"),
    ],
)
def test_agent_skipped_with_a_warning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    options: ScanOptions,
    key: bool,
    note: str,
) -> None:
    model = KevAwareModel()
    report = run_scan(tmp_path, monkeypatch, options, model=model, key=key)
    assert report.summary.agent == ReportAgentSummary(ran=False, note=note, max_steps=8)
    assert all(f.exploit is None for f in report.top_findings)
    assert model.plan_views == []
    assert f"Agent not run: {note}" in caplog.text
    assert md(f"not run ({note})") in render_markdown(report)
    assert "Exploit (agent)" not in render_markdown(report)


def test_agent_skipped_when_the_extra_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "vulnprio.agent.claude", None)  # import fails
    report = run_scan(tmp_path, monkeypatch, ScanOptions(top=2, agent=True))
    assert report.summary.agent is not None
    assert report.summary.agent.ran is False
    assert report.summary.agent.note == (
        'the agent needs extra packages: pip install "vulnprio[agent]"'
    )


def test_agent_crash_never_blocks_the_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async def boom(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("bug")

    monkeypatch.setattr("vulnprio.agent.runner.research_findings", boom)
    report = run_scan(tmp_path, monkeypatch, ScanOptions(top=2, agent=True))
    assert report.summary.agent is not None
    assert report.summary.agent.failed == 2
    assert {f.exploit.note for f in report.top_findings if f.exploit} == {
        "agent error (RuntimeError)"
    }
    assert report_exit_code(report) == 1


# --- JSON -------------------------------------------------------------------------------------


def test_json_carries_the_new_fields_only_with_the_agent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plain = json.loads(render_json(run_scan(tmp_path / "a", monkeypatch, ScanOptions(top=2))))
    assert "agent" not in plain["summary"]
    assert all("exploit" not in f for f in plain["top_findings"] + plain["other_findings"])

    report = run_scan(tmp_path / "b", monkeypatch, ScanOptions(top=2, agent=True))
    data = json.loads(render_json(report))
    assert data["schema_version"] == "1.2"
    assert data["summary"]["agent"]["ran"] is True
    exploit = data["top_findings"][0]["exploit"]
    assert set(exploit) == {"exploit_maturity", "confidence", "evidence", "source", "note"}
    assert all("exploit" not in f for f in data["other_findings"])
    assert Report.model_validate(data) == report  # round-trips


# --- Markdown and HTML ------------------------------------------------------------------------


def labelled_report(results: list[AgentResult]) -> Report:
    """The hostile fixture report with agent results attached (renderer tests)."""
    base = hostile_report()
    summary = ReportAgentSummary(
        ran=True,
        model="claude-test",
        max_steps=8,
        researched=len(results),
        by_label={"weaponized": 1},
        failed=0,
    )
    return base.model_copy(
        update={
            "summary": base.summary.model_copy(update={"agent": summary}),
            "top_findings": [
                f.model_copy(update={"exploit": exploit_from_result(r)})
                for f, r in zip(base.top_findings, results, strict=True)
            ],
        }
    )


def weaponized(evidence: list[Evidence]) -> AgentResult:
    return AgentResult(
        advisory_id="GHSA-xxxx-yyyy-zzzz",
        assessment=ExploitAssessment(
            cve_id="CVE-2026-0001",
            exploit_maturity=ExploitMaturity.WEAPONIZED,
            confidence=Confidence.HIGH,
            evidence=evidence,
        ),
        source=AgentSource.AGENT,
    )


def test_markdown_shows_the_column_evidence_and_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = run_scan(tmp_path, monkeypatch, ScanOptions(top=2, agent=True))
    text = render_markdown(report)
    assert "| Fixed in | Reason | Exploit (agent) |" in text
    assert "|---|---|---|---|---|---|---|---|---|---|---|" in text
    assert "| weaponized (high) |" in text
    assert (
        "**Exploit evidence:** _Agent output: exploit maturity weaponized, high confidence." in text
    )
    assert f"- <{KEV_URL}> — CISA lists the CVE as exploited." in text
    assert "- **Exploit research (agent):** 2 top findings researched by scripted-model" in text
    assert "Labels never change tiers." in text
    # The other-findings table keeps its columns.
    other_header = text.split("## All other findings")[1]
    assert "Exploit" not in other_header


def test_html_shows_the_column_and_evidence_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = run_scan(tmp_path, monkeypatch, ScanOptions(top=2, agent=True))
    page = render_html(report)
    assert "<th>Exploit (agent)</th>" in page
    assert "<td>weaponized (high)</td>" in page
    assert f'<a href="{KEV_URL}" rel="noopener noreferrer">{KEV_URL}</a>' in page
    assert "<li>Exploit research (agent): 2 top findings researched" in page


def test_fallback_is_labelled_as_a_failure() -> None:
    failed = fallback("CVE-2026-0001", "GHSA-xxxx-yyyy-zzzz", "timed out after 60s", steps=3)
    report = labelled_report([failed])
    text = render_markdown(report)
    assert "| unknown (agent failed) |" in text
    assert "Agent exploit research failed (timed out after 60s); exploit maturity unknown." in text
    assert "<td>unknown (agent failed)</td>" in render_html(report)


def test_agent_text_is_escaped_and_unsafe_urls_are_not_linked() -> None:
    evidence = [
        Evidence(url="https://github.com/a/b", summary=HOSTILE_TEXT[:300]),
        Evidence(url='https://github.com/x"><script>alert(1)</script>', summary="Unsafe URL."),
    ]
    report = labelled_report([weaponized(evidence)])
    md_text = render_markdown(report)
    html_text = render_html(report)
    for text in (md_text, html_text):
        assert "<script>alert" not in text
        assert "<img src=x" not in text
    assert not re.search(r"(?<!\\)\[click", md_text)  # brackets escaped: no Markdown links
    assert "<https://github.com/a/b>" in md_text
    assert "<https://github.com/x" not in md_text  # unsafe URL shown as escaped text
    assert 'href="https://github.com/x' not in html_text


def test_report_without_agent_renders_as_before(tmp_path: Path) -> None:
    report = hostile_report()
    assert report.summary.agent is None
    assert "Exploit" not in render_markdown(report)
    assert "Exploit" not in render_html(report)


def test_build_report_requires_one_result_per_top_finding() -> None:
    base = hostile_report()
    with pytest.raises(ValueError, match="one per top finding"):
        build_report(
            input_name="x",
            parsed=ParseResult(
                input_format=InputFormat.CYCLONEDX,
                components=(),
                skipped={},
                duplicates=0,
                warnings=(),
            ),
            sources=[],
            failed_components=[],
            ranked=[],
            top=0,
            explanations=[],
            explanation_stats=base.summary.explanations,
            thresholds=base.summary.thresholds,
            tool_version="0",
            generated_at=datetime(2026, 1, 1, tzinfo=UTC),
            agent_results=[fallback("CVE-1", "GHSA-1", "x")],
        )


# --- CLI --------------------------------------------------------------------------------------


def test_help_lists_the_agent_flags() -> None:
    result = CliRunner().invoke(app, ["scan", "--help"], env={"COLUMNS": "200"})
    # Rich forces styling when it detects CI (GITHUB_ACTIONS), splitting "--agent" with ANSI codes.
    plain = ANSI_ESCAPE.sub("", result.output)
    assert "--agent" in plain
    assert "--agent-max-steps" in plain


@pytest.mark.parametrize("value", ["0", "51", "x"])
def test_invalid_max_steps_is_a_usage_error(tmp_path: Path, value: str) -> None:
    bom = write_bom(tmp_path / "bom.json", ALL_PURLS)
    result = CliRunner().invoke(app, ["scan", str(bom), "--agent", "--agent-max-steps", value])
    assert result.exit_code == 2


def test_cli_scan_with_agent_keeps_the_exit_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ANTHROPIC_API_KEY", FAKE_KEY)
    monkeypatch.setattr("vulnprio.pipeline.AnthropicLLM", OfflineLLM)
    model = KevAwareModel()
    monkeypatch.setattr("vulnprio.agent.claude.ClaudeAgentModel", lambda *_a, **_k: model)
    bom = write_bom(tmp_path / "bom.json", ALL_PURLS)
    config = tmp_path / "c.toml"
    config.write_text("[http]\nmax_retries = 0\n")
    caplog.set_level(logging.DEBUG)
    with respx.mock(assert_all_called=False) as router:
        mock_osv(router)
        mock_sources(router)
        router.get(NVD_API).mock(side_effect=nvd_handler)
        args = ["scan", str(bom), "--top", "2", "--format", "json", "--config", str(config)]
        result = CliRunner().invoke(app, [*args, "--agent", "--agent-max-steps", "4", "--verbose"])
    assert result.exit_code == 1  # tier 1 found, as without --agent
    data = json.loads(result.stdout)
    assert data["summary"]["agent"]["max_steps"] == 4
    # Guardrail 7: tool calls are logged with --verbose; the key and prompts never are.
    assert "agent CVE-2021-44228: check_kev - -> ok" in caplog.text
    assert "fetch_nvd https://nvd.nist.gov/vuln/detail/CVE-2021-44228 -> ok" in caplog.text
    assert FAKE_KEY not in caplog.text + result.output
    assert "UNTRUSTED_TOOL_OUTPUT" not in caplog.text


def test_max_steps_without_agent_warns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.chdir(tmp_path)
    bom = write_bom(tmp_path / "bom.json", ALL_PURLS)
    with respx.mock(assert_all_called=False) as router:
        mock_osv(router)
        mock_sources(router)
        CliRunner().invoke(app, ["scan", str(bom), "--no-llm", "--agent-max-steps", "3"])
    assert "--agent-max-steps has no effect without --agent" in caplog.text


def test_api_never_runs_the_agent() -> None:
    assert ScanOptions().agent is False
