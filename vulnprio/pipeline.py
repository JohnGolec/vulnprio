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

from vulnprio.config import API_KEY_ENV_VAR, Config, model_id
from vulnprio.diff import split_new
from vulnprio.enrich import enrich
from vulnprio.explain import (
    AnthropicLLM,
    Explanation,
    ExplanationStats,
    explain_findings,
    template_explanations,
)
from vulnprio.models import DataState
from vulnprio.parsers import ParseResult, parse_file
from vulnprio.report.model import DiffSummary, Report, build_diff_summary, build_report
from vulnprio.scoring import RankedFinding, rank_findings, tier_counts
from vulnprio.sources.cache import JsonCache
from vulnprio.sources.http import HttpClient
from vulnprio.sources.osv import OsvClient

log = logging.getLogger("vulnprio")

NOTE_NO_LLM = "LLM disabled with --no-llm"
NOTE_NO_KEY = f"{API_KEY_ENV_VAR} is not set"


@dataclass(frozen=True)
class ScanOptions:
    top: int = 10
    use_llm: bool = True
    refresh: bool = False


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
