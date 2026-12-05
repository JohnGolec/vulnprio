from __future__ import annotations

import asyncio
from typing import Any

import httpx
import pytest
import respx

from vulnprio.config import HTTPConfig
from vulnprio.sources.http import HttpClient, SourceError

URL = "https://api.example.test/data"


class FakeSleep:
    def __init__(self) -> None:
        self.delays: list[float] = []

    async def __call__(self, delay: float) -> None:
        self.delays.append(delay)


def _get(sleep: FakeSleep, config: HTTPConfig | None = None) -> Any:
    async def run() -> Any:
        async with HttpClient(config or HTTPConfig(), sleep=sleep) as http:
            return await http.get_json(URL)

    return asyncio.run(run())


@respx.mock
def test_success_returns_json() -> None:
    respx.get(URL).mock(return_value=httpx.Response(200, json={"ok": True}))
    assert _get(FakeSleep()) == {"ok": True}


@respx.mock
def test_sends_user_agent() -> None:
    route = respx.get(URL).mock(return_value=httpx.Response(200, json={}))
    _get(FakeSleep())
    assert route.calls.last.request.headers["User-Agent"].startswith("vulnprio/")


@respx.mock
def test_retries_server_errors_with_exponential_backoff() -> None:
    respx.get(URL).mock(
        side_effect=[httpx.Response(503), httpx.Response(500), httpx.Response(200, json=[1])]
    )
    sleep = FakeSleep()
    assert _get(sleep, HTTPConfig(backoff_base_seconds=0.5)) == [1]
    assert sleep.delays == [0.5, 1.0]


@respx.mock
def test_retries_timeouts_then_gives_up() -> None:
    route = respx.get(URL).mock(side_effect=httpx.ConnectTimeout("slow"))
    sleep = FakeSleep()
    with pytest.raises(SourceError, match="after 4 attempts: ConnectTimeout"):
        _get(sleep, HTTPConfig(max_retries=3))
    assert route.call_count == 4
    assert len(sleep.delays) == 3


@respx.mock
def test_honours_retry_after_on_429() -> None:
    respx.get(URL).mock(
        side_effect=[
            httpx.Response(429, headers={"Retry-After": "7"}),
            httpx.Response(200, json={}),
        ]
    )
    sleep = FakeSleep()
    _get(sleep)
    assert sleep.delays == [7.0]


@respx.mock
def test_client_errors_are_not_retried() -> None:
    route = respx.get(URL).mock(return_value=httpx.Response(404))
    with pytest.raises(SourceError, match="HTTP 404"):
        _get(FakeSleep())
    assert route.call_count == 1


@respx.mock
def test_invalid_json_is_a_source_error() -> None:
    respx.get(URL).mock(return_value=httpx.Response(200, text="<html>oops</html>"))
    with pytest.raises(SourceError, match="not valid JSON"):
        _get(FakeSleep())


@respx.mock
def test_oversized_response_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("vulnprio.sources.http.MAX_RESPONSE_BYTES", 10)
    respx.get(URL).mock(return_value=httpx.Response(200, json={"big": "x" * 100}))
    with pytest.raises(SourceError, match="too large"):
        _get(FakeSleep())


@respx.mock
def test_other_httpx_errors_become_source_errors() -> None:
    route = respx.get(URL).mock(side_effect=httpx.TooManyRedirects("loop"))
    with pytest.raises(SourceError, match="TooManyRedirects"):
        _get(FakeSleep())
    assert route.call_count == 1
