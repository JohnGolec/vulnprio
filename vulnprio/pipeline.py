"""The scan pipeline: parse, look up, enrich, rank, explain, build the report.

Kept apart from the CLI so other front ends (such as a future API endpoint) can reuse it.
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
from vulnprio.enrich import enrich
from vulnprio.explain import (
    AnthropicLLM,
    Explanation,
    ExplanationStats,
    explain_findings,
    template_explanations,
)
from vulnprio.models import DataState
from vulnprio.parsers import parse_file
from vulnprio.report.model import Report, build_report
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


async def scan(path: Path, config: Config, options: ScanOptions) -> Report:
    """Run the whole pipeline. Raises InputError for unusable input; sources never raise."""
    parsed = parse_file(path, config.input.max_file_bytes)
    for warning in parsed.warnings:
        log.warning("%s", warning)
    log.info(
        "Parsed %s: %d components, %d skipped, %d duplicates removed",
        parsed.input_format.value,
        len(parsed.components),
        parsed.skipped_total,
        parsed.duplicates,
    )

    cache = JsonCache(config.cache.dir, config.cache.ttl_hours * 3600, refresh=options.refresh)
    async with HttpClient(config.http) as http:
        osv = await OsvClient(http, cache).lookup(parsed.components)
        enriched = await enrich(osv.matches, http, cache)
    sources = (osv.status, *enriched.statuses)
    for status in sources:
        if not status.available or status.detail:
            log.warning("%s: %s", status.name, status.detail or "unavailable")

    findings = enriched.findings
    log.info(
        "Found %d vulnerabilities: %d in KEV, %d with EPSS, %d with CVSS, %d without a CVE id",
        len(findings),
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
        input_name=path.name,
        parsed=parsed,
        sources=sources,
        failed_components=osv.failed_components,
        ranked=ranked,
        top=options.top,
        explanations=explanations,
        explanation_stats=stats,
        thresholds=config.scoring,
        tool_version=package_version("vulnprio"),
        generated_at=datetime.now(UTC).replace(microsecond=0),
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
