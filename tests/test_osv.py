"""OSV lookup against recorded API responses, served through respx."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import respx

from tests.osv_helpers import (
    ALL,
    CLEAN,
    LOG4J,
    REQUESTS,
    XTEXT,
    load_vuln,
    mock_osv,
    querybatch_handler,
    run_lookup,
    vuln_handler,
)
from vulnprio.sources.cache import JsonCache
from vulnprio.sources.osv import OsvResult


class Clock:
    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


def _summary(result: OsvResult) -> list[tuple[str, str | None, str, str | None]]:
    return [
        (m.component.name, m.advisory.cve_id, m.advisory.id, m.fixed_version)
        for m in result.matches
    ]


@pytest.fixture
def cache(tmp_path: Path) -> JsonCache:
    return JsonCache(tmp_path / "cache", ttl_seconds=24 * 3600, clock=Clock())


def test_lookup_merges_aliases_and_finds_fixes(cache: JsonCache) -> None:
    with respx.mock(assert_all_called=False) as router:
        mock_osv(router)
        result = run_lookup(ALL, cache)

    log4j = "org.apache.logging.log4j:log4j-core"
    assert _summary(result) == [
        ("golang.org/x/text", "CVE-2021-38561", "GHSA-ppp9-7jff-5vj2", "0.3.7"),
        ("golang.org/x/text", "CVE-2022-32149", "GHSA-69ch-w2m2-3vjp", "0.3.8"),
        ("golang.org/x/text", "CVE-2026-56851", "GO-2026-6629", "0.41.0"),
        ("golang.org/x/text", "CVE-2026-56852", "GO-2026-5970", "0.39.0"),
        (log4j, "CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q", "2.15.0"),
        (log4j, "CVE-2021-44832", "GHSA-8489-44mv-ggj8", "2.17.1"),
        (log4j, "CVE-2021-45046", "GHSA-7rjr-3q55-vv33", "2.16.0"),
        (log4j, "CVE-2021-45105", "GHSA-p6xc-xr62-6r2g", "2.17.0"),
        (log4j, "CVE-2025-68161", "GHSA-vc5p-v9hr-52mj", "2.25.3"),
        (log4j, "CVE-2026-34477", "GHSA-6hg6-v5c8-fphq", "2.25.4"),
        (log4j, "CVE-2026-34479", "GHSA-h383-gmxw-35v2", "2.25.4"),
        (log4j, "CVE-2026-34480", "GHSA-3pxv-7cmr-fjr4", "2.25.4"),
        ("requests", "CVE-2023-32681", "GHSA-j8r2-6x86-q33q", "2.31.0"),
        ("requests", "CVE-2024-35195", "GHSA-9wx4-h78v-vm56", "2.32.0"),
        ("requests", "CVE-2024-47081", "GHSA-9hjg-9r4m-mvj7", "2.32.4"),
        ("requests", "CVE-2026-25645", "GHSA-gc5v-m9x4-r6x2", "2.33.0"),
        ("lodash", "CVE-2020-28500", "GHSA-29mw-wpgm-hmr9", "4.17.21"),
        ("lodash", "CVE-2021-23337", "GHSA-35jh-r3h4-6jhm", "4.17.21"),
        ("lodash", "CVE-2025-13465", "GHSA-xxjr-mmjv-4gpg", "4.17.23"),
        ("lodash", "CVE-2026-4800", "GHSA-r5fr-rjxr-66jc", "4.18.0"),
    ]
    assert result.status.available
    assert result.status.detail == ""
    assert result.failed_components == ()


def test_duplicate_records_merge_into_one_advisory(cache: JsonCache) -> None:
    with respx.mock(assert_all_called=False) as router:
        mock_osv(router)
        result = run_lookup([REQUESTS], cache)
    advisory = next(m.advisory for m in result.matches if m.advisory.cve_id == "CVE-2023-32681")
    assert advisory.id == "GHSA-j8r2-6x86-q33q"  # has CVSS; PYSEC-2023-74 does not
    assert advisory.aliases == ("CVE-2023-32681", "PYSEC-2023-74")
    assert [s.type for s in advisory.severity] == ["CVSS_V3"]
    assert advisory.summary
    assert advisory.complete


def test_same_input_gives_same_output(tmp_path: Path) -> None:
    results = []
    for run in range(2):
        with respx.mock(assert_all_called=False) as router:
            mock_osv(router)
            results.append(run_lookup(ALL, JsonCache(tmp_path / str(run), 3600, clock=Clock())))
    assert results[0].matches == results[1].matches


def test_second_run_uses_cache_without_network(cache: JsonCache) -> None:
    with respx.mock(assert_all_called=False) as router:
        mock_osv(router)
        first = run_lookup(ALL, cache)
    with respx.mock(assert_all_called=False) as router:
        batch, vuln = mock_osv(router)
        second = run_lookup(ALL, cache)
    assert batch.call_count == 0
    assert vuln.call_count == 0
    assert second.matches == first.matches
    assert second.status.as_of == first.status.as_of


def test_refresh_ignores_cache(tmp_path: Path) -> None:
    with respx.mock(assert_all_called=False) as router:
        mock_osv(router)
        run_lookup([REQUESTS], JsonCache(tmp_path, 3600))
    with respx.mock(assert_all_called=False) as router:
        batch, vuln = mock_osv(router)
        run_lookup([REQUESTS], JsonCache(tmp_path, 3600, refresh=True))
    assert batch.call_count == 1
    assert vuln.call_count == 8


def test_expired_records_reused_when_modified_time_unchanged(tmp_path: Path) -> None:
    clock = Clock()
    cache = JsonCache(tmp_path, 3600, clock=clock)
    with respx.mock(assert_all_called=False) as router:
        mock_osv(router)
        run_lookup([REQUESTS], cache)
    clock.now += 2 * 3600  # past the TTL
    with respx.mock(assert_all_called=False) as router:
        batch, vuln = mock_osv(router)
        run_lookup([REQUESTS], cache)
    assert batch.call_count == 1  # batch results expire
    assert vuln.call_count == 0  # records whose modified time matches do not


def test_network_down_falls_back_to_stale_cache(tmp_path: Path) -> None:
    clock = Clock()
    cache = JsonCache(tmp_path, 3600, clock=clock)
    with respx.mock(assert_all_called=False) as router:
        mock_osv(router)
        first = run_lookup(ALL, cache)
    clock.now += 3 * 24 * 3600
    with respx.mock(assert_all_called=False) as router:
        down = httpx.ConnectError("offline")
        mock_osv(router, batch=down, vuln=down)
        second = run_lookup(ALL, cache)
    assert second.matches == first.matches
    assert second.status.available
    assert "stale cache" in second.status.detail


def test_network_down_without_cache_marks_source_unavailable(cache: JsonCache) -> None:
    with respx.mock(assert_all_called=False) as router:
        down = httpx.ConnectError("offline")
        mock_osv(router, batch=down, vuln=down)
        result = run_lookup(ALL, cache)
    assert result.matches == ()
    assert not result.status.available
    assert result.failed_components == tuple(ALL)
    assert "lookup failed for 5 components" in result.status.detail


def test_failed_detail_fetch_keeps_finding_as_incomplete(cache: JsonCache) -> None:
    def flaky(request: httpx.Request, vuln_id: str) -> httpx.Response:
        if vuln_id == "GO-2026-6629":
            return httpx.Response(503)
        return vuln_handler(request, vuln_id)

    with respx.mock(assert_all_called=False) as router:
        mock_osv(router, vuln=flaky)
        result = run_lookup([XTEXT], cache)
    incomplete = [m for m in result.matches if not m.advisory.complete]
    assert [m.advisory.id for m in incomplete] == ["GO-2026-6629"]
    assert incomplete[0].fixed_version is None
    assert "1 advisory fetches failed" in result.status.detail


def test_withdrawn_records_are_skipped(cache: JsonCache) -> None:
    def withdrawn(request: httpx.Request, vuln_id: str) -> httpx.Response:
        record = load_vuln(vuln_id)
        if vuln_id == "GO-2026-5970":
            record["withdrawn"] = "2026-11-01T00:00:00Z"
        return httpx.Response(200, json=record)

    with respx.mock(assert_all_called=False) as router:
        mock_osv(router, vuln=withdrawn)
        result = run_lookup([XTEXT], cache)
    assert "GO-2026-5970" not in {m.advisory.id for m in result.matches}
    assert result.withdrawn_skipped == 1


def test_pagination_follows_page_tokens(cache: JsonCache) -> None:
    def paged(request: httpx.Request) -> httpx.Response:
        query = json.loads(request.content)["queries"][0]
        if "page_token" not in query:
            vulns = [{"id": "GO-2026-5970", "modified": "x"}]
            return httpx.Response(
                200, json={"results": [{"vulns": vulns, "next_page_token": "p2"}]}
            )
        assert query["page_token"] == "p2"
        assert query["package"]["name"] == "golang.org/x/text"  # query is repeated
        return httpx.Response(200, json={"results": [{"vulns": [{"id": "GO-2026-6629"}]}]})

    with respx.mock(assert_all_called=False) as router:
        batch, _ = mock_osv(router, batch=paged)
        result = run_lookup([XTEXT], cache)
    assert batch.call_count == 2
    assert {m.advisory.id for m in result.matches} == {"GO-2026-5970", "GO-2026-6629"}


def test_unsafe_ids_are_never_requested(cache: JsonCache) -> None:
    def evil(request: httpx.Request) -> httpx.Response:
        vulns = [{"id": "../../admin"}, {"id": "GO-2026-5970"}]
        return httpx.Response(200, json={"results": [{"vulns": vulns}]})

    with respx.mock(assert_all_called=False) as router:
        _, vuln = mock_osv(router, batch=evil)
        result = run_lookup([XTEXT], cache)
    requested = [call.request.url.path for call in vuln.calls]
    assert requested == ["/v1/vulns/GO-2026-5970"]
    assert [m.advisory.id for m in result.matches] == ["GO-2026-5970"]


def test_malformed_batch_response_is_a_source_failure(cache: JsonCache) -> None:
    with respx.mock(assert_all_called=False) as router:
        mock_osv(router, batch=lambda request: httpx.Response(200, json={"results": "nope"}))
        result = run_lookup([LOG4J, CLEAN], cache)
    assert not result.status.available
    assert "unexpected response shape" in result.status.detail


def test_record_with_wrong_id_is_rejected(cache: JsonCache) -> None:
    def swapped(request: httpx.Request, vuln_id: str) -> httpx.Response:
        return httpx.Response(200, json=load_vuln("GO-2026-6629"))  # always the same record

    with respx.mock(assert_all_called=False) as router:
        mock_osv(router, batch=querybatch_handler, vuln=swapped)
        result = run_lookup([XTEXT], cache)
    complete = {m.advisory.id for m in result.matches if m.advisory.complete}
    assert complete == {"GO-2026-6629"}
