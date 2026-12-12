"""The scan pipeline: parse, look up, enrich, rank, explain, build the report.

Kept apart from the CLI so other front ends (the API endpoint in vulnprio.api) reuse it.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib.metadata import version as package_version
from pathlib import Path

from vulnprio.agent.models import AgentResult, AgentStats, fallback
from vulnprio.config import API_KEY_ENV_VAR, Config, model_id, nvd_api_key
from vulnprio.diff import split_new
from vulnprio.enrich import enrich
from vulnprio.explain import (
    AnthropicLLM,
    Explanation,
    ExplanationStats,
    explain_findings,
    finding_key,
    template_explanations,
)
from vulnprio.models import DataState
from vulnprio.parsers import ParseResult, parse_file
from vulnprio.report.model import (
    DiffSummary,
    Report,
    ReportAgentSummary,
    build_diff_summary,
    build_report,
)
from vulnprio.scoring import RankedFinding, rank_findings, tier_counts
from vulnprio.sources.cache import JsonCache
from vulnprio.sources.http import HttpClient
from vulnprio.sources.nvd import NvdClient
from vulnprio.sources.osv import OsvClient

log = logging.getLogger("vulnprio")

NOTE_NO_LLM = "LLM disabled with --no-llm"
NOTE_NO_KEY = f"{API_KEY_ENV_VAR} is not set"
NOTE_AGENT_NO_LLM = "--agent is ignored with --no-llm"
NOTE_AGENT_NOT_INSTALLED = 'the agent needs extra packages: pip install "vulnprio[agent]"'


@dataclass(frozen=True)
class ScanOptions:
    top: int = 10
    use_llm: bool = True
    refresh: bool = False
    agent: bool = False  # research exploit evidence for the top findings (--agent)
    agent_max_steps: int | None = None  # None: [agent] max_steps from the config


@dataclass(frozen=True)
class ScanInput:
    """A parsed input and the name to show for it (a file name, never a full path)."""

    name: str
    parsed: ParseResult


def load_input(path: Path, config: Config) -> ScanInput:
    """Read and parse one file. Raises InputError for unusable input."""
    parsed = parse_file(path, config.input.max_file_bytes)
    for warning in parsed.warnings:
        log.warning("%s: %s", path.name, warning)
    log.info(
        "Parsed %s (%s): %d components, %d skipped, %d duplicates removed",
        path.name,
        parsed.input_format.value,
        len(parsed.components),
        parsed.skipped_total,
        parsed.duplicates,
    )
    return ScanInput(path.name, parsed)


async def scan(
    path: Path, config: Config, options: ScanOptions, *, baseline: Path | None = None
) -> Report:
    """Run the whole pipeline on a file. Raises InputError for unusable input."""
    target = load_input(path, config)
    base = load_input(baseline, config) if baseline is not None else None
    return await scan_input(target, config, options, baseline=base)


async def scan_input(
    target: ScanInput,
    config: Config,
    options: ScanOptions,
    *,
    baseline: ScanInput | None = None,
) -> Report:
    """Run the pipeline on parsed input. Sources never raise.

    With ``baseline``, only vulnerabilities absent from the baseline are enriched, ranked
    and reported (see vulnprio.diff).
    """
    cache = JsonCache(config.cache.dir, config.cache.ttl_hours * 3600, refresh=options.refresh)
    diff_summary: DiffSummary | None = None
    async with HttpClient(config.http) as http:
        osv_client = OsvClient(http, cache)
        osv = await osv_client.lookup(target.parsed.components)
        matches = osv.matches
        if baseline is not None:
            base_osv = await osv_client.lookup(baseline.parsed.components)
            result = split_new(osv.matches, base_osv.matches)
            matches = result.new
            diff_summary = build_diff_summary(
                baseline.name, baseline.parsed, base_osv.failed_components, result
            )
            log.info(
                "Compared with %s: %d new, %d already in the baseline, %d resolved",
                baseline.name,
                len(result.new),
                result.existing,
                result.resolved,
            )
            if base_osv.failed_components:
                log.warning(
                    "%d baseline components could not be looked up; their vulnerabilities "
                    "are reported as new",
                    len(base_osv.failed_components),
                )
        enriched = await enrich(matches, http, cache)
    sources = (osv.status, *enriched.statuses)
    for status in sources:
        if not status.available or status.detail:
            log.warning("%s: %s", status.name, status.detail or "unavailable")

    findings = enriched.findings
    log.info(
        "Found %d %svulnerabilities: %d in KEV, %d with EPSS, %d with CVSS, %d without a CVE id",
        len(findings),
        "new " if baseline is not None else "",
        sum(1 for f in findings if f.kev_state is DataState.PRESENT),
        sum(1 for f in findings if f.epss_state is DataState.PRESENT),
        sum(1 for f in findings if f.cvss is not None),
        sum(1 for f in findings if f.kev_state is DataState.NO_CVE),
    )
    ranked = rank_findings(findings, config.scoring)
    counts = tier_counts(ranked)
    log.info("Ranked: %s", ", ".join(f"{t.label} {counts[t]}" for t in counts))

    top = ranked[: options.top]
    explanations, stats = await _explain(top, config, options)
    agent_results, agent_summary = await _research(top, config, options, cache)

    return build_report(
        input_name=target.name,
        parsed=target.parsed,
        sources=sources,
        failed_components=osv.failed_components,
        ranked=ranked,
        top=options.top,
        explanations=explanations,
        explanation_stats=stats,
        thresholds=config.scoring,
        tool_version=package_version("vulnprio"),
        generated_at=datetime.now(UTC).replace(microsecond=0),
        diff=diff_summary,
        agent_results=agent_results,
        agent=agent_summary,
    )


async def _research(
    top: Sequence[RankedFinding], config: Config, options: ScanOptions, cache: JsonCache
) -> tuple[tuple[AgentResult, ...], ReportAgentSummary | None]:
    """Run the research agent on the top findings when --agent is set.

    It only adds labels and evidence; tiers and ranks are already final. Every problem
    (no key, missing extra, any error) leaves the scan running.
    """
    if not options.agent:
        return (), None
    max_steps = options.agent_max_steps or config.agent.max_steps

    def skipped(note: str) -> tuple[tuple[AgentResult, ...], ReportAgentSummary]:
        log.warning("Agent not run: %s", note)
        return (), ReportAgentSummary(ran=False, note=note, max_steps=max_steps)

    if not options.use_llm:
        return skipped(NOTE_AGENT_NO_LLM)
    api_key = os.environ.get(API_KEY_ENV_VAR, "").strip()
    if not api_key:
        return skipped(NOTE_NO_KEY)
    try:
        from vulnprio.agent.claude import ClaudeAgentModel
        from vulnprio.agent.runner import research_findings
    except ImportError:
        return skipped(NOTE_AGENT_NOT_INSTALLED)
    if not top:
        return (), ReportAgentSummary(ran=True, model=model_id(), max_steps=max_steps)

    model = ClaudeAgentModel(api_key, model_id(), config.llm)
    try:
        async with HttpClient(config.http) as http:
            nvd = NvdClient(http, cache, api_key=nvd_api_key())
            results, agent_stats = await research_findings(
                top,
                model,
                osv=OsvClient(http, cache),
                nvd=nvd,
                http=http,
                config=config.agent,
                max_steps=max_steps,
            )
    except Exception as exc:  # the agent must never stop the scan
        log.warning("Agent failed: %s; exploit maturity set to unknown", type(exc).__name__)
        note = f"agent error ({type(exc).__name__})"
        results = tuple(fallback(finding_key(r), r.finding.match.advisory.id, note) for r in top)
        agent_stats = AgentStats(
            model=model.model,
            requested=len(top),
            by_label={"unknown": len(top)},
            failed=len(top),
        )
    finally:
        await model.aclose()
    return results, ReportAgentSummary(
        ran=True,
        model=agent_stats.model,
        max_steps=max_steps,
        researched=agent_stats.requested,
        by_label=agent_stats.by_label,
        failed=agent_stats.failed,
    )


async def _explain(
    top: Sequence[RankedFinding], config: Config, options: ScanOptions
) -> tuple[tuple[Explanation, ...], ExplanationStats]:
    if not top:
        return (), ExplanationStats(llm_enabled=options.use_llm)
    if not options.use_llm:
        return template_explanations(top, NOTE_NO_LLM)
    api_key = os.environ.get(API_KEY_ENV_VAR, "").strip()
    if not api_key:
        log.warning("%s; using template text (pass --no-llm to silence this)", NOTE_NO_KEY)
        return template_explanations(top, NOTE_NO_KEY)
    llm = AnthropicLLM(api_key, model_id(), config.llm)
    try:
        return await explain_findings(top, llm, config.llm)
    finally:
        await llm.aclose()
