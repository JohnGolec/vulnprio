"""HttpClient.get_text: the page fetcher behind fetch_reference."""

from __future__ import annotations

import asyncio

import httpx
import pytest
import respx

from tests.agent_helpers import no_sleep, page
from vulnprio.agent.urls import UrlPolicy
from vulnprio.config import HTTPConfig
from vulnprio.sources.http import HttpClient, SourceError, TextResponse, UrlRefused

POLICY = UrlPolicy()
START = "https://github.com/owner/poc"


def get_text(url: str = START, max_bytes: int = 1024 * 1024) -> TextResponse:
    async def run() -> TextResponse:
        async with HttpClient(HTTPConfig(max_retries=1), sleep=no_sleep) as http:
            return await http.get_text(url, allow=POLICY.check, max_bytes=max_bytes)

    return asyncio.run(run())


@respx.mock
def test_returns_text_and_final_url() -> None:
    route = respx.get(START).mock(return_value=page("<p>hello</p>"))
    result = get_text()
    assert result == TextResponse(url=START, content_type="text/html", text="<p>hello</p>")
    assert "text/html" in route.calls.last.request.headers["Accept"]


@respx.mock
def test_follows_redirect_within_the_allowlist() -> None:
    respx.get(START).mock(
        return_value=httpx.Response(302, headers={"Location": "/owner/poc/blob/main/x.py"})
    )
    respx.get(f"{START}/blob/main/x.py").mock(return_value=page("print(1)", "text/plain"))
    result = get_text()
    assert result.url == f"{START}/blob/main/x.py"
    assert result.text == "print(1)"


@respx.mock
def test_redirect_to_a_refused_host_is_never_requested() -> None:
    respx.get(START).mock(
        return_value=httpx.Response(301, headers={"Location": "https://evil.example/steal"})
    )
    evil = respx.get("https://evil.example/steal").mock(return_value=page("gotcha"))
    with pytest.raises(UrlRefused, match=r"evil\.example is not on the allowlist"):
        get_text()
    assert evil.call_count == 0


@respx.mock
def test_redirect_to_http_is_refused() -> None:
    respx.get(START).mock(
        return_value=httpx.Response(302, headers={"Location": "http://github.com/owner/poc"})
    )
    with pytest.raises(UrlRefused, match="only https"):
        get_text()


def test_refused_start_url_sends_nothing() -> None:
    with respx.mock(assert_all_called=False) as router:
        route = router.get("https://evil.example/").mock(return_value=page("x"))
        with pytest.raises(UrlRefused):
            get_text("https://evil.example/")
        assert route.call_count == 0


@respx.mock
def test_redirect_loop_is_cut_off() -> None:
    respx.get(START).mock(return_value=httpx.Response(302, headers={"Location": START}))
    with pytest.raises(SourceError, match="more than 5 redirects"):
        get_text()


@respx.mock
def test_binary_content_type_refused() -> None:
    respx.get(START).mock(return_value=page("PK...", "application/zip"))
    with pytest.raises(SourceError, match="unsupported content type application/zip"):
        get_text()


@respx.mock
def test_oversized_page_refused() -> None:
    respx.get(START).mock(return_value=page("x" * 5000))
    with pytest.raises(SourceError, match="too large"):
        get_text(max_bytes=1000)


@respx.mock
def test_charset_is_honoured() -> None:
    respx.get(START).mock(
        return_value=httpx.Response(
            200,
            content="café".encode("latin-1"),
            headers={"Content-Type": "text/plain; charset=latin-1"},
        )
    )
    assert get_text().text == "café"


@respx.mock
def test_http_error_is_a_source_error() -> None:
    respx.get(START).mock(return_value=httpx.Response(404))
    with pytest.raises(SourceError, match="HTTP 404"):
        get_text()
