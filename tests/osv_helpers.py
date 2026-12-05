"""Serve recorded OSV responses through respx."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import respx

from vulnprio.config import HTTPConfig
from vulnprio.models import Component, Ecosystem
from vulnprio.sources.cache import JsonCache
from vulnprio.sources.http import HttpClient
from vulnprio.sources.osv import OSV_API, OsvClient, OsvResult

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "osv"
QUERYBATCH_URL = f"{OSV_API}/querybatch"
VULN_URL = rf"{OSV_API}/vulns/(?P<vuln_id>[^/]+)$"


def component(name: str, version: str, ecosystem: Ecosystem) -> Component:
    return Component(name=name, version=version, ecosystem=ecosystem, purl=f"pkg:generic/{name}")


REQUESTS = component("requests", "2.25.0", Ecosystem.PYPI)
LODASH = component("lodash", "4.17.20", Ecosystem.NPM)
LOG4J = component("org.apache.logging.log4j:log4j-core", "2.14.1", Ecosystem.MAVEN)
XTEXT = component("golang.org/x/text", "v0.3.6", Ecosystem.GO)
CLEAN = component("left-pad", "1.3.0", Ecosystem.NPM)
ALL = [REQUESTS, LODASH, LOG4J, XTEXT, CLEAN]


def load_vuln(vuln_id: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / "vulns" / f"{vuln_id}.json").read_text())
    return data


def _batch_table() -> dict[tuple[str, str, str], dict[str, Any]]:
    recorded = json.loads((FIXTURES / "querybatch.json").read_text())
    return {
        (q["package"]["name"], q["package"]["ecosystem"], q["version"]): result
        for q, result in zip(
            recorded["request"]["queries"], recorded["response"]["results"], strict=True
        )
    }


def querybatch_handler(request: httpx.Request) -> httpx.Response:
    table = _batch_table()
    queries = json.loads(request.content)["queries"]
    results = [
        table.get((q["package"]["name"], q["package"]["ecosystem"], q["version"]), {})
        for q in queries
    ]
    return httpx.Response(200, json={"results": results})


def vuln_handler(request: httpx.Request, vuln_id: str) -> httpx.Response:
    path = FIXTURES / "vulns" / f"{vuln_id}.json"
    if not path.is_file():
        return httpx.Response(404, json={"code": 5, "message": "Bug not found."})
    return httpx.Response(200, json=load_vuln(vuln_id))


def mock_osv(
    router: respx.MockRouter,
    *,
    batch: Callable[[httpx.Request], httpx.Response] | Exception | None = None,
    vuln: Callable[..., httpx.Response] | Exception | None = None,
) -> tuple[respx.Route, respx.Route]:
    batch_route = router.post(QUERYBATCH_URL).mock(side_effect=batch or querybatch_handler)
    vuln_route = router.get(url__regex=VULN_URL).mock(side_effect=vuln or vuln_handler)
    return batch_route, vuln_route


async def _no_sleep(_delay: float) -> None:
    return None


def run_lookup(components: list[Component], cache: JsonCache) -> OsvResult:
    async def run() -> OsvResult:
        async with HttpClient(HTTPConfig(max_retries=1), sleep=_no_sleep) as http:
            return await OsvClient(http, cache).lookup(components)

    return asyncio.run(run())
