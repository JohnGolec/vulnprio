"""The research graph and runner with a scripted model: loop, step limit, timeout, fallback."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path

import pytest
import respx
from langsmith.utils import tracing_is_enabled

from tests.agent_helpers import (
    LOG4SHELL_CVE,
    LOG4SHELL_GHSA,
    log4shell,
    mock_agent_sources,
    no_sleep,
)
from tests.test_scoring import finding, rank_one
from vulnprio.agent.models import AgentResult, AgentSource, AgentStats, ExploitMaturity
from vulnprio.agent.protocol import AgentModelError, AgentView, Finish, PlanDecision, ToolRequest
from vulnprio.agent.runner import research_findings
from vulnprio.agent.tools import KEV_CATALOG_URL
from vulnprio.config import AgentConfig, HTTPConfig
from vulnprio.scoring import RankedFinding
from vulnprio.sources.cache import JsonCache
from vulnprio.sources.http import HttpClient
from vulnprio.sources.nvd import NvdClient
from vulnprio.sources.osv import OsvClient
from vulnprio.sources.ratelimit import RateLimiter

PlanStep = PlanDecision | Exception | Callable[[AgentView], Awaitable[PlanDecision]]
KEV = ToolRequest("call_kev", "check_kev")
NVD = ToolRequest("call_nvd", "fetch_nvd")
KEV_EVIDENCE = [{"url": KEV_CATALOG_URL, "summary": "CISA lists the CVE as exploited."}]


class ScriptedModel:
    model = "scripted-model"

    def __init__(
        self,
        plans: Sequence[PlanStep] = (),
        assessments: Sequence[str | Exception] = (),
        *,
        default: PlanDecision | None = None,
    ) -> None:
        self.plans = list(plans)
        self.assessments = list(assessments)
        self.default = default or Finish()
        self.plan_views: list[AgentView] = []
        self.assess_views: list[AgentView] = []
        self.tracing_seen: list[object] = []

    async def plan(self, view: AgentView) -> PlanDecision:
        self.plan_views.append(view)
        self.tracing_seen.append(tracing_is_enabled())
        step: PlanStep = self.plans.pop(0) if self.plans else self.default
        if isinstance(step, Exception):
            raise step
        if callable(step):
            return await step(view)
        return step

    async def assess(self, view: AgentView) -> str:
        self.assess_views.append(view)
        item = self.assessments.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def assessment(
    key: str = LOG4SHELL_CVE,
    maturity: str = "weaponized",
    evidence: list[dict[str, str]] | None = None,
    confidence: str = "high",
) -> str:
    """Defaults to a valid answer for a run that called check_kev on Log4Shell."""
    if evidence is None:
        evidence = KEV_EVIDENCE if maturity == "weaponized" else []
    return json.dumps(
        {
            "cve_id": key,
            "exploit_maturity": maturity,
            "evidence": evidence,
            "confidence": confidence,
        }
    )


UNKNOWN = assessment(maturity="unknown", confidence="low")


async def research_then_finish(view: AgentView) -> PlanDecision:
    """check_kev, then fetch_nvd, then finish: enough research for any label."""
    steps = (KEV, NVD)
    return steps[len(view.transcript)] if len(view.transcript) < len(steps) else Finish()


def run(
    model: ScriptedModel,
    tmp_path: Path,
    top: Sequence[RankedFinding] | None = None,
    *,
    config: AgentConfig | None = None,
    max_steps: int | None = None,
) -> tuple[tuple[AgentResult, ...], AgentStats]:
    async def go() -> tuple[tuple[AgentResult, ...], AgentStats]:
        cache = JsonCache(tmp_path, 3600)
        async with HttpClient(HTTPConfig(max_retries=0), sleep=no_sleep) as http:
            return await research_findings(
                top if top is not None else [rank_one(log4shell())],
                model,
                osv=OsvClient(http, cache),
                nvd=NvdClient(http, cache, limiter=RateLimiter(100, 1.0, sleep=no_sleep)),
                http=http,
                config=config or AgentConfig(),
                max_steps=max_steps,
            )

    with respx.mock(assert_all_called=False) as router:
        mock_agent_sources(router)
        return asyncio.run(go())


# --- The loop -------------------------------------------------------------------------------


def test_plan_research_assess_happy_path(tmp_path: Path) -> None:
    model = ScriptedModel([KEV, NVD, Finish()], [assessment()])
    (result,), stats = run(model, tmp_path)
    assert result.source is AgentSource.AGENT
    assert result.assessment.exploit_maturity is ExploitMaturity.WEAPONIZED
    assert result.advisory_id == LOG4SHELL_GHSA
    assert result.steps == 2
    assert stats == AgentStats(
        model="scripted-model", requested=1, by_label={"weaponized": 1}, failed=0
    )


def test_tool_results_are_fed_back_to_the_model(tmp_path: Path) -> None:
    model = ScriptedModel([KEV, NVD, Finish()], [assessment()])
    run(model, tmp_path)
    first, second, third = model.plan_views
    assert first.transcript == ()
    assert [t.tool for t in second.transcript] == ["check_kev"]
    assert "is in the CISA KEV catalog" in second.transcript[0].result
    assert [t.tool for t in third.transcript] == ["check_kev", "fetch_nvd"]
    assert third.finding["cve_id"] == LOG4SHELL_CVE
    assert "advisory_text" not in third.finding  # only the scanner's own data


def test_assess_sees_the_urls_fetched_in_this_run(tmp_path: Path) -> None:
    model = ScriptedModel([KEV, NVD, Finish()], [assessment()])
    run(model, tmp_path)
    (view,) = model.assess_views
    assert "https://www.cisa.gov/known-exploited-vulnerabilities-catalog" in view.citable_urls
    assert f"https://nvd.nist.gov/vuln/detail/{LOG4SHELL_CVE}" in view.citable_urls


def test_refused_tool_calls_do_not_stop_the_run(tmp_path: Path) -> None:
    model = ScriptedModel([ToolRequest("c1", "run_shell", {"cmd": "id"}), Finish()], [UNKNOWN])
    (result,), _ = run(model, tmp_path)
    assert result.source is AgentSource.AGENT
    assert model.plan_views[1].transcript[0].result == "Refused: unknown tool."


def test_model_may_answer_unknown_itself(tmp_path: Path) -> None:
    model = ScriptedModel([Finish()], [assessment(maturity="unknown", confidence="low")])
    (result,), stats = run(model, tmp_path)
    assert result.source is AgentSource.AGENT  # a valid answer, not a failure
    assert stats.failed == 0
    assert stats.by_label == {"unknown": 1}


# --- Guardrail 3: step limit and timeout ----------------------------------------------------


def test_step_limit_gives_unknown(tmp_path: Path) -> None:
    model = ScriptedModel(default=KEV)  # never stops calling tools
    (result,), stats = run(model, tmp_path, max_steps=3)
    assert result.source is AgentSource.FALLBACK
    assert result.assessment.exploit_maturity is ExploitMaturity.UNKNOWN
    assert result.note == "step limit reached (3 tool calls)"
    assert result.steps == 3
    assert len(model.plan_views) == 4
    assert model.assess_views == []
    assert stats.failed == 1


def test_step_limit_defaults_to_config(tmp_path: Path) -> None:
    model = ScriptedModel(default=KEV)
    (result,), _ = run(model, tmp_path, config=AgentConfig(max_steps=2))
    assert result.note == "step limit reached (2 tool calls)"


def test_finishing_on_the_last_allowed_step_is_fine(tmp_path: Path) -> None:
    model = ScriptedModel([KEV, KEV, Finish()], [assessment()])
    (result,), _ = run(model, tmp_path, max_steps=2)
    assert result.source is AgentSource.AGENT


def test_timeout_gives_unknown(tmp_path: Path) -> None:
    async def slow(_view: AgentView) -> PlanDecision:
        await asyncio.sleep(10)
        return Finish()

    model = ScriptedModel([KEV, slow])
    (result,), _ = run(model, tmp_path, config=AgentConfig(timeout_seconds=0.05))
    assert result.source is AgentSource.FALLBACK
    assert result.note == "timed out after 0.05s"
    assert result.steps == 1  # the tool call made before the stall


def test_recursion_backstop_gives_unknown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("vulnprio.agent.graph.recursion_limit", lambda _steps: 3)
    model = ScriptedModel(default=KEV)
    (result,), _ = run(model, tmp_path)
    assert result.note == "graph step limit reached"


# --- Guardrail 6: failures fall back without blocking -----------------------------------------


def test_invalid_assessment_is_retried_once(tmp_path: Path) -> None:
    model = ScriptedModel([Finish()], ["not json", UNKNOWN])
    (result,), _ = run(model, tmp_path)
    assert result.source is AgentSource.AGENT
    first, second = model.assess_views
    assert first.problem == ""
    assert second.problem == "invalid JSON"


def test_invalid_assessment_twice_gives_unknown(tmp_path: Path) -> None:
    bad = json.dumps({"cve_id": LOG4SHELL_CVE, "exploit_maturity": "maybe", "confidence": "high"})
    model = ScriptedModel([Finish()], [bad, bad])
    (result,), _ = run(model, tmp_path)
    assert result.source is AgentSource.FALLBACK
    assert result.note == "assessment rejected twice: JSON does not match the schema"


def test_assessment_for_another_cve_is_rejected(tmp_path: Path) -> None:
    other = assessment(key="CVE-2014-0160")
    model = ScriptedModel([Finish()], [other, other])
    (result,), _ = run(model, tmp_path)
    assert result.note == (
        "assessment rejected twice: cve_id CVE-2014-0160 does not match the finding"
    )


@pytest.mark.parametrize("stage", ["plan", "assess"])
def test_model_errors_give_unknown(tmp_path: Path, stage: str) -> None:
    error = AgentModelError("rate limited")
    model = ScriptedModel([error]) if stage == "plan" else ScriptedModel([Finish()], [error])
    (result,), _ = run(model, tmp_path)
    assert result.source is AgentSource.FALLBACK
    assert result.note == "model unavailable: rate limited"


def test_unexpected_errors_give_unknown(tmp_path: Path) -> None:
    model = ScriptedModel([RuntimeError("bug")])
    (result,), _ = run(model, tmp_path)
    assert result.note == "agent error (RuntimeError)"


def test_one_failure_does_not_affect_other_findings(tmp_path: Path) -> None:
    top = [
        rank_one(log4shell()),
        rank_one(finding("CVE-2026-0002", cvss=9.0, package="other")),
        rank_one(finding("CVE-2026-0003", cvss=8.0, package="third")),
    ]

    async def plan_for(view: AgentView) -> PlanDecision:
        if view.finding["cve_id"] == "CVE-2026-0002":
            raise AgentModelError("overloaded")
        return Finish()

    class PerFinding(ScriptedModel):
        async def plan(self, view: AgentView) -> PlanDecision:
            await plan_for(view)
            return await research_then_finish(view)

        async def assess(self, view: AgentView) -> str:
            key = view.finding["cve_id"]
            return assessment(
                key=key, maturity="none_found" if key != LOG4SHELL_CVE else "weaponized"
            )

    results, stats = run(PerFinding(), tmp_path, top)
    assert [r.assessment.cve_id for r in results] == [
        LOG4SHELL_CVE,
        "CVE-2026-0002",
        "CVE-2026-0003",
    ]  # same order as the ranking
    assert [r.source for r in results] == [
        AgentSource.AGENT,
        AgentSource.FALLBACK,
        AgentSource.AGENT,
    ]
    assert stats.by_label == {"weaponized": 1, "none_found": 1, "unknown": 1}
    assert stats.failed == 1


def test_concurrency_is_limited(tmp_path: Path) -> None:
    active = [0]
    peak = [0]

    async def tracked(_view: AgentView) -> PlanDecision:
        active[0] += 1
        peak[0] = max(peak[0], active[0])
        await asyncio.sleep(0.01)
        active[0] -= 1
        return Finish()

    class Tracked(ScriptedModel):
        async def plan(self, view: AgentView) -> PlanDecision:
            return await tracked(view)

        async def assess(self, view: AgentView) -> str:
            return assessment(key=view.finding["cve_id"], maturity="none_found")

    top = [rank_one(finding(f"CVE-2026-{i:04d}", package=f"p{i}")) for i in range(1, 7)]
    results, _ = run(Tracked(), tmp_path, top, config=AgentConfig(concurrency=2))
    assert len(results) == 6
    assert peak[0] == 2


def test_langsmith_tracing_is_forced_off(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LANGSMITH_TRACING", "true")
    monkeypatch.setenv("LANGCHAIN_TRACING_V2", "true")
    model = ScriptedModel([Finish()], [assessment()])
    run(model, tmp_path)
    assert model.tracing_seen == [False]


def test_agent_never_changes_the_ranking(tmp_path: Path) -> None:
    top = [rank_one(log4shell()), rank_one(finding("CVE-2026-0002", cvss=9.0, package="b"))]
    before = [(r.tier, r.rule, r.reason, r.model_dump()) for r in top]

    class Downgrade(ScriptedModel):
        async def assess(self, view: AgentView) -> str:
            return assessment(key=view.finding["cve_id"], maturity="none_found")

    run(Downgrade(default=Finish()), tmp_path, top)
    assert [(r.tier, r.rule, r.reason, r.model_dump()) for r in top] == before
