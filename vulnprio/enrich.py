"""Attach EPSS, KEV and CVSS data to each vulnerability match.

EPSS and KEV are fetched concurrently. Each field records why it has or lacks a value
(``DataState``), so a report can tell "not in KEV" apart from "KEV unavailable" and
from "no CVE id to look up".
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass

from vulnprio.models import DataState, EnrichedFinding, SourceStatus, VulnMatch
from vulnprio.sources.cache import JsonCache
from vulnprio.sources.cvss import best_score
from vulnprio.sources.epss import EpssClient, EpssResult
from vulnprio.sources.http import HttpClient
from vulnprio.sources.kev import KevResult, load_kev


@dataclass(frozen=True)
class EnrichmentResult:
    findings: tuple[EnrichedFinding, ...]
    statuses: tuple[SourceStatus, ...]  # EPSS, KEV


async def enrich(
    matches: Sequence[VulnMatch], http: HttpClient, cache: JsonCache
) -> EnrichmentResult:
    cves = {m.advisory.cve_id for m in matches if m.advisory.cve_id}
    epss, kev = await asyncio.gather(EpssClient(http, cache).lookup(cves), load_kev(http, cache))
    return combine(matches, epss, kev)


def combine(matches: Sequence[VulnMatch], epss: EpssResult, kev: KevResult) -> EnrichmentResult:
    """Pure: merge already-fetched source data into findings."""
    findings = []
    for match in matches:
        cve = match.advisory.cve_id
        if cve is None:
            epss_state = kev_state = DataState.NO_CVE
        else:
            if cve in epss.scores:
                epss_state = DataState.PRESENT
            elif cve in epss.unavailable:
                epss_state = DataState.UNAVAILABLE
            else:
                epss_state = DataState.NOT_FOUND
            if not kev.available:
                kev_state = DataState.UNAVAILABLE
            elif cve in kev.entries:
                kev_state = DataState.PRESENT
            else:
                kev_state = DataState.NOT_FOUND
        findings.append(
            EnrichedFinding(
                match=match,
                epss=epss.scores.get(cve) if cve else None,
                epss_state=epss_state,
                kev=kev.entries.get(cve) if cve and kev.available else None,
                kev_state=kev_state,
                cvss=best_score(match.advisory.severity),
            )
        )
    return EnrichmentResult(findings=tuple(findings), statuses=(epss.status, kev.status))
