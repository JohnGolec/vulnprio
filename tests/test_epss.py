from __future__ import annotations

from pathlib import Path

import httpx
import pytest
import respx

from tests.enrich_helpers import epss_items, mock_sources, with_http
from vulnprio.sources.cache import JsonCache
from vulnprio.sources.epss import (
    MAX_PARAM_CHARS,
    MAX_PER_REQUEST,
    EpssClient,
    EpssResult,
    _batches,
)


class Clock:
    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def cache(tmp_path: Path) -> JsonCache:
    return JsonCache(tmp_path, 24 * 3600, clock=Clock())


def _lookup(cache: JsonCache, cves: list[str]) -> EpssResult:
    return with_http(lambda http: EpssClient(http, cache).lookup(cves))


FIXTURE_CVES = sorted(epss_items())


def test_scores_parsed_from_recorded_response(cache: JsonCache) -> None:
    with respx.mock(assert_all_called=False) as router:
        mock_sources(router)
        result = _lookup(cache, FIXTURE_CVES)
    assert set(result.scores) == set(FIXTURE_CVES)
    log4shell = result.scores["CVE-2021-44228"]
    assert log4shell.probability == pytest.approx(0.99999)
    assert log4shell.percentile == pytest.approx(1.0)
    assert log4shell.score_date == "2026-12-04"
    assert result.status.available
    assert result.status.version == "scores dated 2026-12-04"


def test_unscored_and_invalid_ids(cache: JsonCache) -> None:
    with respx.mock(assert_all_called=False) as router:
        route, _ = mock_sources(router)
        result = _lookup(cache, ["CVE-2021-44228", "CVE-2099-99999", "GHSA-xxxx", "CVE-1;rm"])
    assert set(result.scores) == {"CVE-2021-44228"}
    assert result.unavailable == frozenset()
    assert route.calls.last.request.url.params["cve"] == "CVE-2021-44228,CVE-2099-99999"


def test_batches_respect_count_and_length_limits() -> None:
    cves = [f"CVE-2020-{n:07d}" for n in range(1, 400)]  # 16-character ids
    batches = _batches(cves)
    assert [c for b in batches for c in b] == cves
    for batch in batches:
        assert len(batch) <= MAX_PER_REQUEST
        assert len(",".join(batch)) <= MAX_PARAM_CHARS


def test_many_cves_are_split_across_requests(cache: JsonCache) -> None:
    cves = [f"CVE-2020-{n:05d}" for n in range(10000, 10250)]

    def handler(request: httpx.Request) -> httpx.Response:
        asked = request.url.params["cve"].split(",")
        assert len(request.url.params["cve"]) <= MAX_PARAM_CHARS
        data = [{"cve": c, "epss": "0.5", "percentile": "0.5", "date": "2026-12-04"} for c in asked]
        return httpx.Response(200, json={"total": len(data), "offset": 0, "data": data})

    with respx.mock(assert_all_called=False) as router:
        route, _ = mock_sources(router, epss=handler)
        result = _lookup(cache, cves)
    assert route.call_count == 3
    assert len(result.scores) == 250


def test_offset_pagination(cache: JsonCache) -> None:
    items = epss_items()
    cves = ["CVE-2021-44228", "CVE-2021-45046", "CVE-2021-45105"]

    def paged(request: httpx.Request) -> httpx.Response:
        offset = int(request.url.params.get("offset", "0"))
        page = [items[c] for c in cves][offset : offset + 2]
        return httpx.Response(200, json={"total": 3, "offset": offset, "data": page})

    with respx.mock(assert_all_called=False) as router:
        route, _ = mock_sources(router, epss=paged)
        result = _lookup(cache, cves)
    assert route.call_count == 2
    assert set(result.scores) == set(cves)


def test_second_run_uses_cache_including_unscored(cache: JsonCache) -> None:
    cves = ["CVE-2021-44228", "CVE-2099-99999"]
    with respx.mock(assert_all_called=False) as router:
        mock_sources(router)
        _lookup(cache, cves)
    with respx.mock(assert_all_called=False) as router:
        route, _ = mock_sources(router)
        result = _lookup(cache, cves)
    assert route.call_count == 0
    assert set(result.scores) == {"CVE-2021-44228"}


def test_all_empty_batch_is_not_cached(cache: JsonCache) -> None:
    """The API answers oversized requests with an empty 200; never cache that as 'no score'."""
    empty = httpx.Response(200, json={"total": 0, "offset": 0, "data": []})
    with respx.mock(assert_all_called=False) as router:
        mock_sources(router, epss=lambda request: empty)
        _lookup(cache, ["CVE-2021-44228"])
    with respx.mock(assert_all_called=False) as router:
        route, _ = mock_sources(router)
        result = _lookup(cache, ["CVE-2021-44228"])
    assert route.call_count == 1
    assert "CVE-2021-44228" in result.scores


def test_failure_without_cache_marks_cves_unavailable(cache: JsonCache) -> None:
    with respx.mock(assert_all_called=False) as router:
        mock_sources(router, epss=httpx.ConnectError("offline"))
        result = _lookup(cache, ["CVE-2021-44228", "CVE-2023-32681"])
    assert result.scores == {}
    assert result.unavailable == {"CVE-2021-44228", "CVE-2023-32681"}
    assert not result.status.available
    assert "no score available for 2 CVEs" in result.status.detail


def test_failure_falls_back_to_stale_cache(tmp_path: Path) -> None:
    clock = Clock()
    cache = JsonCache(tmp_path, 3600, clock=clock)
    with respx.mock(assert_all_called=False) as router:
        mock_sources(router)
        _lookup(cache, ["CVE-2021-44228"])
    clock.now += 3 * 24 * 3600
    with respx.mock(assert_all_called=False) as router:
        mock_sources(router, epss=httpx.ConnectError("offline"))
        result = _lookup(cache, ["CVE-2021-44228"])
    assert "CVE-2021-44228" in result.scores
    assert result.status.available
    assert "stale cache" in result.status.detail


@pytest.mark.parametrize(
    "item",
    [
        {"cve": "CVE-2021-44228", "epss": "1.5", "percentile": "0.9", "date": "2026-12-04"},
        {"cve": "CVE-2021-44228", "epss": "abc", "percentile": "0.9", "date": "2026-12-04"},
        {"cve": "CVE-2021-44228", "epss": "0.5", "percentile": "0.9", "date": "<script>"},
    ],
)
def test_out_of_range_or_malformed_values_rejected(cache: JsonCache, item: dict[str, str]) -> None:
    response = httpx.Response(200, json={"total": 1, "offset": 0, "data": [item]})
    with respx.mock(assert_all_called=False) as router:
        mock_sources(router, epss=lambda request: response)
        result = _lookup(cache, ["CVE-2021-44228"])
    assert result.scores == {}
    assert result.unavailable == {"CVE-2021-44228"}


def test_unrequested_cves_in_response_are_ignored(cache: JsonCache) -> None:
    items = epss_items()
    extra = [items["CVE-2021-44228"], items["CVE-2021-45046"]]
    response = httpx.Response(200, json={"total": 2, "offset": 0, "data": extra})
    with respx.mock(assert_all_called=False) as router:
        mock_sources(router, epss=lambda request: response)
        result = _lookup(cache, ["CVE-2021-44228"])
    assert set(result.scores) == {"CVE-2021-44228"}
