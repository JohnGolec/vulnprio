"""Serve recorded EPSS and KEV responses through respx."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any, TypeVar

import httpx
import respx

from vulnprio.config import HTTPConfig
from vulnprio.sources.epss import EPSS_API
from vulnprio.sources.http import HttpClient
from vulnprio.sources.kev import KEV_URL

FIXTURES = Path(__file__).resolve().parent / "fixtures"
T = TypeVar("T")


def epss_items() -> dict[str, dict[str, Any]]:
    data = json.loads((FIXTURES / "epss" / "epss.json").read_text())["response"]["data"]
    return {item["cve"]: item for item in data}


def kev_feed() -> dict[str, Any]:
    feed: dict[str, Any] = json.loads((FIXTURES / "kev" / "kev-subset.json").read_text())
    return feed


def epss_handler(request: httpx.Request) -> httpx.Response:
    items = epss_items()
    asked = request.url.params["cve"].split(",")
    data = [items[c] for c in asked if c in items]
    return httpx.Response(
        200,
        json={"status": "OK", "total": len(data), "offset": 0, "limit": 100, "data": data},
    )


def mock_sources(
    router: respx.MockRouter,
    *,
    epss: Callable[[httpx.Request], httpx.Response] | Exception | None = None,
    kev: Callable[[httpx.Request], httpx.Response] | Exception | None = None,
) -> tuple[respx.Route, respx.Route]:
    epss_route = router.get(EPSS_API).mock(side_effect=epss or epss_handler)
    kev_route = router.get(KEV_URL).mock(
        side_effect=kev or (lambda request: httpx.Response(200, json=kev_feed()))
    )
    return epss_route, kev_route


async def _no_sleep(_delay: float) -> None:
    return None


def with_http(action: Callable[[HttpClient], Awaitable[T]]) -> T:
    """Run ``action`` with a client that retries once and never really sleeps."""

    async def run() -> T:
        async with HttpClient(HTTPConfig(max_retries=1), sleep=_no_sleep) as http:
            return await action(http)

    return asyncio.run(run())
