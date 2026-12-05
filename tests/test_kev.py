from __future__ import annotations

from datetime import date
from pathlib import Path

import httpx
import pytest
import respx

from tests.enrich_helpers import kev_feed, mock_sources, with_http
from vulnprio.sources.cache import JsonCache
from vulnprio.sources.kev import KevResult, load_kev


class Clock:
    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def cache(tmp_path: Path) -> JsonCache:
    return JsonCache(tmp_path, 24 * 3600, clock=Clock())


def _load(cache: JsonCache) -> KevResult:
    return with_http(lambda http: load_kev(http, cache))


def test_loads_recorded_feed(cache: JsonCache) -> None:
    with respx.mock(assert_all_called=False) as router:
        mock_sources(router)
        result = _load(cache)
    log4shell = result.entries["CVE-2021-44228"]
    assert log4shell.date_added == date(2021, 12, 10)
    assert log4shell.due_date == date(2021, 12, 24)
    assert log4shell.ransomware_use is True
    assert "Log4j" in log4shell.name
    assert result.available
    assert result.status.version == f"catalog {kev_feed()['catalogVersion']}"
    assert result.status.detail == ""


def test_ransomware_unknown_is_false(cache: JsonCache) -> None:
    feed = kev_feed()
    feed["vulnerabilities"][0]["knownRansomwareCampaignUse"] = "Unknown"
    cve = feed["vulnerabilities"][0]["cveID"]
    with respx.mock(assert_all_called=False) as router:
        mock_sources(router, kev=lambda request: httpx.Response(200, json=feed))
        result = _load(cache)
    assert result.entries[cve].ransomware_use is False


def test_feed_is_cached(cache: JsonCache) -> None:
    with respx.mock(assert_all_called=False) as router:
        mock_sources(router)
        _load(cache)
    with respx.mock(assert_all_called=False) as router:
        _, route = mock_sources(router)
        result = _load(cache)
    assert route.call_count == 0
    assert "CVE-2021-44228" in result.entries


def test_malformed_entries_skipped_and_counted(cache: JsonCache) -> None:
    feed = kev_feed()
    feed["vulnerabilities"] += [
        {"cveID": "not-a-cve", "dateAdded": "2026-01-01"},
        {"cveID": "CVE-2026-0001", "dateAdded": "yesterday"},
    ]
    with respx.mock(assert_all_called=False) as router:
        mock_sources(router, kev=lambda request: httpx.Response(200, json=feed))
        result = _load(cache)
    assert result.available
    assert "CVE-2021-44228" in result.entries
    assert "skipped 2 malformed catalog entries" in result.status.detail


@pytest.mark.parametrize("body", [{"vulnerabilities": "nope"}, [], {"title": "x"}])
def test_malformed_catalog_is_unavailable(cache: JsonCache, body: object) -> None:
    with respx.mock(assert_all_called=False) as router:
        mock_sources(router, kev=lambda request: httpx.Response(200, json=body))
        result = _load(cache)
    assert not result.available
    assert result.entries == {}
    assert "unexpected feed format" in result.status.detail


def test_failure_without_cache_is_unavailable(cache: JsonCache) -> None:
    with respx.mock(assert_all_called=False) as router:
        mock_sources(router, kev=httpx.ConnectError("offline"))
        result = _load(cache)
    assert not result.available
    assert not result.status.available


def test_failure_falls_back_to_stale_cache(tmp_path: Path) -> None:
    clock = Clock()
    cache = JsonCache(tmp_path, 3600, clock=clock)
    with respx.mock(assert_all_called=False) as router:
        mock_sources(router)
        _load(cache)
    clock.now += 7 * 24 * 3600
    with respx.mock(assert_all_called=False) as router:
        mock_sources(router, kev=httpx.ConnectError("offline"))
        result = _load(cache)
    assert result.available
    assert "CVE-2021-44228" in result.entries
    assert "used stale cache" in result.status.detail
