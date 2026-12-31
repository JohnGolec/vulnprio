"""Run the research agent over the top findings.

Each finding gets its own graph run with a fresh ledger, under a step limit and a
per-finding timeout. Any failure (timeout, step limit, model or tool error, rejected
output, even a bug) becomes an "unknown" result with a note; it never stops the scan.
Findings run concurrently up to ``[agent] concurrency``.

LangSmith tracing is forced off for every run, whatever the environment says, so no
finding data or tool output leaves the machine except to the model API and the tools.
"""

from __future__ import annotations

import asyncio
import logging
from collections import Counter
from collections.abc import Sequence

from langgraph.errors import GraphRecursionError
from langsmith.run_helpers import tracing_context

from vulnprio.config import AgentConfig
from vulnprio.explain import finding_key
from vulnprio.scoring import RankedFinding
from vulnprio.sources.http import HttpClient
from vulnprio.sources.nvd import NvdClient
from vulnprio.sources.osv import OsvClient

from .graph import GraphDeps, run_graph
from .models import (
    AgentResult,
    AgentSource,
    AgentStats,
    FallbackCause,
    ValidationIssue,
    fallback,
)
from .prompts import finding_payload
from .protocol import AgentModel
from .tools import RunLedger, ToolContext
from .urls import UrlPolicy

log = logging.getLogger(__name__)


async def research_finding(
    ranked: RankedFinding,
    model: AgentModel,
    *,
    osv: OsvClient,
    nvd: NvdClient,
    http: HttpClient,
    config: AgentConfig,
    max_steps: int,
) -> AgentResult:
    key = finding_key(ranked)
    advisory_id = ranked.finding.match.advisory.id
    ledger = RunLedger()
    ctx = ToolContext(
        finding=ranked.finding,
        osv=osv,
        nvd=nvd,
        http=http,
        policy=UrlPolicy(config.vendor_domains),
        config=config,
    )
    deps = GraphDeps(
        model=model,
        ctx=ctx,
        ledger=ledger,
        finding=finding_payload(ranked),
        key=key,
        max_steps=max_steps,
    )
    try:
        with tracing_context(enabled=False):
            state = await asyncio.wait_for(run_graph(deps), timeout=config.timeout_seconds)
    except TimeoutError:  # also a recorded timeout replayed by the eval
        note = f"timed out after {config.timeout_seconds:g}s"
        return _failed(key, advisory_id, note, len(ledger.calls), cause=FallbackCause.TIMEOUT)
    except GraphRecursionError:
        steps = len(ledger.calls)
        cause = FallbackCause.STEP_LIMIT
        return _failed(key, advisory_id, "graph step limit reached", steps, cause=cause)
    except Exception as exc:  # the agent must never stop the scan
        log.debug("agent %s crashed", key, exc_info=True)
        return _failed(key, advisory_id, f"agent error ({type(exc).__name__})", len(ledger.calls))
    issues = tuple(state["issues"])
    if state["failure"] or state["assessment"] is None:
        note = state["failure"] or "no assessment"
        cause = state["cause"] or FallbackCause.AGENT_ERROR
        return _failed(key, advisory_id, note, state["steps"], issues, cause=cause)
    return AgentResult(
        advisory_id=advisory_id,
        assessment=state["assessment"],
        source=AgentSource.AGENT,
        steps=state["steps"],
        issues=issues,
    )


async def research_findings(
    top: Sequence[RankedFinding],
    model: AgentModel,
    *,
    osv: OsvClient,
    nvd: NvdClient,
    http: HttpClient,
    config: AgentConfig,
    max_steps: int | None = None,
) -> tuple[tuple[AgentResult, ...], AgentStats]:
    """Research each finding. Results are in the same order as ``top``."""
    steps = max_steps if max_steps is not None else config.max_steps
    slots = asyncio.Semaphore(config.concurrency)

    async def one(ranked: RankedFinding) -> AgentResult:
        async with slots:
            return await research_finding(
                ranked, model, osv=osv, nvd=nvd, http=http, config=config, max_steps=steps
            )

    results = tuple(await asyncio.gather(*(one(r) for r in top)))
    stats = agent_stats(results, model.model)
    labels = ", ".join(f"{n} {label}" for label, n in stats.by_label.items()) or "none"
    log.info("Agent: %d researched (%s); %d failed", stats.requested, labels, stats.failed)
    return results, stats


def agent_stats(results: Sequence[AgentResult], model: str | None) -> AgentStats:
    counts = Counter(r.assessment.exploit_maturity.value for r in results)
    order = ("weaponized", "poc_public", "none_found", "unknown")
    return AgentStats(
        model=model,
        requested=len(results),
        by_label={label: counts[label] for label in order if counts[label]},
        failed=sum(1 for r in results if r.source is AgentSource.FALLBACK),
    )


def _failed(
    key: str,
    advisory_id: str,
    note: str,
    steps: int,
    issues: tuple[ValidationIssue, ...] = (),
    *,
    cause: FallbackCause = FallbackCause.AGENT_ERROR,
) -> AgentResult:
    log.warning("Agent %s: %s; exploit maturity set to unknown", key, note)
    return fallback(key, advisory_id, note, steps, issues, cause)
