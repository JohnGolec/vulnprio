from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import httpx
import respx

from tests.enrich_helpers import mock_sources, with_http
from tests.osv_helpers import ALL, mock_osv, run_lookup
from vulnprio.enrich import EnrichmentResult, combine, enrich
from vulnprio.models import (
    Advisory,
    Component,
    DataState,
    Ecosystem,
    EpssScore,
    SourceStatus,
    VulnMatch,
)
from vulnprio.sources.cache import JsonCache
from vulnprio.sources.epss import EpssResult
from vulnprio.sources.kev import KevResult

PKG = Component(name="pkg", version="1.0.0", ecosystem=Ecosystem.NPM, purl="pkg:npm/pkg@1.0.0")


def _match(advisory_id: str, cve: str | None) -> VulnMatch:
    return VulnMatch(component=PKG, advisory=Advisory(id=advisory_id, cve_id=cve))


def _epss(scored: Sequence[str], unavailable: Sequence[str] = ()) -> EpssResult:
    scores = {
        c: EpssScore(cve_id=c, probability=0.5, percentile=0.9, score_date="2026-12-04")
        for c in scored
    }
    return EpssResult(
        scores=scores,
        unavailable=frozenset(unavailable),
        status=SourceStatus(name="EPSS", available=not unavailable),
    )


def _kev(available: bool = True) -> KevResult:
    return KevResult(
        entries={}, available=available, status=SourceStatus(name="KEV", available=available)
    )


def test_states_distinguish_missing_from_unavailable_from_no_cve() -> None:
    matches = [
        _match("GHSA-1", "CVE-2026-0001"),  # scored
        _match("GHSA-2", "CVE-2026-0002"),  # EPSS has no score
        _match("GHSA-3", "CVE-2026-0003"),  # EPSS failed
        _match("GHSA-4", None),  # GHSA-only advisory
    ]
    result = combine(matches, _epss(["CVE-2026-0001"], ["CVE-2026-0003"]), _kev())
    states = [(f.epss_state, f.kev_state) for f in result.findings]
    assert states == [
        (DataState.PRESENT, DataState.NOT_FOUND),
        (DataState.NOT_FOUND, DataState.NOT_FOUND),
        (DataState.UNAVAILABLE, DataState.NOT_FOUND),
        (DataState.NO_CVE, DataState.NO_CVE),
    ]
    assert result.findings[0].epss is not None
    assert result.findings[3].epss is None


def test_kev_unavailable_marks_every_cve() -> None:
    result = combine([_match("GHSA-1", "CVE-2026-0001")], _epss([]), _kev(available=False))
    assert result.findings[0].kev_state is DataState.UNAVAILABLE
    assert result.findings[0].kev is None


def _pipeline(tmp_path: Path) -> EnrichmentResult:
    cache = JsonCache(tmp_path, 3600)
    with respx.mock(assert_all_called=False) as router:
        mock_osv(router)
        mock_sources(router)
        osv = run_lookup(ALL, cache)
        return with_http(lambda http: enrich(osv.matches, http, cache))


def test_end_to_end_with_recorded_data(tmp_path: Path) -> None:
    result = _pipeline(tmp_path)
    by_cve = {f.match.advisory.cve_id: f for f in result.findings}
    assert len(result.findings) == 20

    log4shell = by_cve["CVE-2021-44228"]
    assert log4shell.kev_state is DataState.PRESENT
    assert log4shell.kev is not None
    assert log4shell.kev.ransomware_use
    assert log4shell.epss is not None
    assert log4shell.epss.probability > 0.99
    assert log4shell.cvss is not None
    assert log4shell.cvss.base_score == 10.0

    requests_cve = by_cve["CVE-2023-32681"]
    assert requests_cve.kev_state is DataState.NOT_FOUND
    assert requests_cve.epss_state is DataState.PRESENT

    v4_only = by_cve["CVE-2026-34480"]  # log4j advisory with only a CVSS 4.0 vector
    assert v4_only.cvss is not None
    assert v4_only.cvss.version == "4.0"

    no_cvss = by_cve["CVE-2026-56851"]  # GO-2026-6629: Go advisories carry no CVSS
    assert no_cvss.cvss is None
    assert [s.name for s in result.statuses] == ["FIRST EPSS", "CISA KEV"]
    assert all(s.available for s in result.statuses)


def test_sources_down_never_crash(tmp_path: Path) -> None:
    cache = JsonCache(tmp_path, 3600)
    with respx.mock(assert_all_called=False) as router:
        mock_osv(router)
        osv = run_lookup(ALL, cache)
    with respx.mock(assert_all_called=False) as router:
        down = httpx.ConnectError("offline")
        mock_sources(router, epss=down, kev=down)
        result = with_http(lambda http: enrich(osv.matches, http, cache))
    assert len(result.findings) == 20
    assert {f.epss_state for f in result.findings} == {DataState.UNAVAILABLE}
    assert {f.kev_state for f in result.findings} == {DataState.UNAVAILABLE}
    assert not any(s.available for s in result.statuses)
