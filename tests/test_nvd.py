"""NVD source: parsing, caching, the optional API key, rate limits and failures."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path

import httpx
import pytest
import respx

from tests.agent_helpers import LOG4SHELL_CVE, nvd_handler
from tests.enrich_helpers import with_http
from vulnprio.config import HTTPConfig, nvd_api_key
from vulnprio.envfile import load_env_file
from vulnprio.sources.cache import JsonCache
from vulnprio.sources.http import HttpClient, SourceError
from vulnprio.sources.nvd import (
    FREE_CALLS_PER_PERIOD,
    KEY_CALLS_PER_PERIOD,
    NVD_API,
    NvdClient,
    NvdRecord,
)
from vulnprio.sources.ratelimit import RateLimiter

SECRET = "nvd-key-DO-NOT-LOG-123456"


def lookup(cache: JsonCache, cve: str, *, api_key: str | None = None) -> NvdRecord | None:
    async def action(http: HttpClient) -> NvdRecord | None:
        client = NvdClient(http, cache, api_key=api_key, limiter=RateLimiter(100, 1.0))
        return await client.lookup(cve)

    return with_http(action)


@respx.mock
def test_parses_references_and_tags(tmp_path: Path) -> None:
    respx.get(NVD_API).mock(side_effect=nvd_handler)
    record = lookup(JsonCache(tmp_path, 3600), LOG4SHELL_CVE)
    assert record is not None
    assert record.cve_id == LOG4SHELL_CVE
    assert record.status == "Analyzed"
    assert record.url == f"https://nvd.nist.gov/vuln/detail/{LOG4SHELL_CVE}"
    exploit = [r for r in record.references if "Exploit" in r.tags]
    assert len(record.references) == 103
    assert len(exploit) == 22


@respx.mock
def test_unknown_cve_is_none_and_cached(tmp_path: Path) -> None:
    route = respx.get(NVD_API).mock(side_effect=nvd_handler)
    cache = JsonCache(tmp_path, 3600)
    assert lookup(cache, "CVE-2099-0001") is None
    assert lookup(cache, "CVE-2099-0001") is None
    assert route.call_count == 1


@respx.mock
def test_cache_hit_skips_network(tmp_path: Path) -> None:
    route = respx.get(NVD_API).mock(side_effect=nvd_handler)
    cache = JsonCache(tmp_path, 3600)
    first = lookup(cache, LOG4SHELL_CVE)
    second = lookup(cache, LOG4SHELL_CVE)
    assert first == second
    assert route.call_count == 1


@respx.mock
def test_invalid_cve_id_is_refused_without_a_request(tmp_path: Path) -> None:
    route = respx.get(NVD_API).mock(side_effect=nvd_handler)
    with pytest.raises(SourceError, match="not a CVE id"):
        lookup(JsonCache(tmp_path, 3600), "CVE-2021-1&x=1")
    assert route.call_count == 0


@respx.mock
def test_api_key_sent_only_when_set_and_never_logged(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    route = respx.get(NVD_API).mock(side_effect=nvd_handler)
    caplog.set_level(logging.DEBUG)
    lookup(JsonCache(tmp_path / "a", 3600), LOG4SHELL_CVE)
    assert "apiKey" not in route.calls.last.request.headers
    lookup(JsonCache(tmp_path / "b", 3600), LOG4SHELL_CVE, api_key=SECRET)
    assert route.calls.last.request.headers["apiKey"] == SECRET
    assert SECRET not in caplog.text


@respx.mock
def test_403_is_retried_as_a_rate_limit(tmp_path: Path) -> None:
    route = respx.get(NVD_API).mock(
        side_effect=[httpx.Response(403), httpx.Response(200, json={"totalResults": 0})]
    )
    assert lookup(JsonCache(tmp_path, 3600), LOG4SHELL_CVE) is None
    assert route.call_count == 2


@respx.mock
def test_failure_falls_back_to_stale_cache(tmp_path: Path) -> None:
    clock = [1000.0]
    cache = JsonCache(tmp_path, 60, clock=lambda: clock[0])
    respx.get(NVD_API).mock(side_effect=nvd_handler)
    fresh = lookup(cache, LOG4SHELL_CVE)
    clock[0] += 3600  # expired
    respx.get(NVD_API).mock(side_effect=httpx.ConnectError("down"))
    assert lookup(cache, LOG4SHELL_CVE) == fresh


@respx.mock
def test_failure_without_cache_raises(tmp_path: Path) -> None:
    respx.get(NVD_API).mock(side_effect=httpx.ConnectError("down"))
    with pytest.raises(SourceError):
        lookup(JsonCache(tmp_path, 3600), LOG4SHELL_CVE)


@respx.mock
def test_unexpected_shape_is_a_source_error(tmp_path: Path) -> None:
    respx.get(NVD_API).mock(return_value=httpx.Response(200, json={"nope": 1}))
    with pytest.raises(SourceError, match="unexpected response shape"):
        lookup(JsonCache(tmp_path, 3600), LOG4SHELL_CVE)


def test_limit_follows_the_api_key(tmp_path: Path) -> None:
    async def build(key: str | None) -> int:
        async with httpx.AsyncClient() as raw:
            http = HttpClient(HTTPConfig(), client=raw)
            client = NvdClient(http, JsonCache(tmp_path, 1), api_key=key)
            return client._limiter.max_calls

    assert asyncio.run(build(None)) == FREE_CALLS_PER_PERIOD == 5
    assert asyncio.run(build(SECRET)) == KEY_CALLS_PER_PERIOD == 50


def test_rate_limiter_waits_for_the_window() -> None:
    now = [0.0]
    slept: list[float] = []

    async def sleep(delay: float) -> None:
        slept.append(delay)
        now[0] += delay

    async def run() -> None:
        limiter = RateLimiter(5, 30.0, clock=lambda: now[0], sleep=sleep)
        for _ in range(6):
            await limiter.acquire()

    asyncio.run(run())
    assert slept == [30.0]  # the 6th call waits until the 1st leaves the window


def test_nvd_key_loads_from_dotenv(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    env.write_text(f"NVD_API_KEY={SECRET}\n")
    assert load_env_file(env) == ["NVD_API_KEY"]
    assert nvd_api_key() == SECRET


def test_nvd_key_unset_is_none() -> None:
    assert nvd_api_key() is None
