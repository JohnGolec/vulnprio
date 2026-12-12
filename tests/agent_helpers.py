"""Shared setup for agent tests: a real-data finding, tool context and mocked sources."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from datetime import date
from pathlib import Path
from typing import Any, TypeVar

import httpx
import respx

from tests.osv_helpers import vuln_handler
from vulnprio.agent.tools import RunLedger, ToolContext
from vulnprio.agent.urls import UrlPolicy
from vulnprio.config import AgentConfig, HTTPConfig
from vulnprio.models import (
    Advisory,
    Component,
    DataState,
    Ecosystem,
    EnrichedFinding,
    KevEntry,
    VulnMatch,
)
from vulnprio.sources.cache import JsonCache
from vulnprio.sources.http import HttpClient
from vulnprio.sources.nvd import NVD_API, NvdClient
from vulnprio.sources.osv import OSV_API, OsvClient
from vulnprio.sources.ratelimit import RateLimiter

NVD_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "nvd"
LOG4SHELL_GHSA = "GHSA-jfh8-c2jp-5v3q"
LOG4SHELL_CVE = "CVE-2021-44228"
T = TypeVar("T")


def log4shell(*, kev_state: DataState = DataState.PRESENT) -> EnrichedFinding:
    component = Component(
        name="org.apache.logging.log4j:log4j-core",
        version="2.14.1",
        ecosystem=Ecosystem.MAVEN,
        purl="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
    )
    advisory = Advisory(id=LOG4SHELL_GHSA, cve_id=LOG4SHELL_CVE, summary="Log4Shell")
    kev = (
        KevEntry(
            cve_id=LOG4SHELL_CVE,
            date_added=date(2021, 12, 10),
            due_date=date(2021, 12, 24),
            ransomware_use=True,
            name="Apache Log4j2 Remote Code Execution Vulnerability",
        )
        if kev_state is DataState.PRESENT
        else None
    )
    return EnrichedFinding(
        match=VulnMatch(component=component, advisory=advisory, fixed_version="2.15.0"),
        epss_state=DataState.NOT_FOUND,
        kev=kev,
        kev_state=kev_state,
    )


def nvd_handler(request: httpx.Request) -> httpx.Response:
    cve = request.url.params.get("cveId", "")
    path = NVD_FIXTURES / f"{cve}.json"
    if not path.is_file():
        return httpx.Response(200, json={"totalResults": 0, "vulnerabilities": []})
    return httpx.Response(200, json=json.loads(path.read_text()))


def mock_agent_sources(router: respx.MockRouter) -> tuple[respx.Route, respx.Route]:
    osv = router.get(url__regex=rf"{OSV_API}/vulns/(?P<vuln_id>[^/]+)$").mock(
        side_effect=vuln_handler
    )
    nvd = router.get(NVD_API).mock(side_effect=nvd_handler)
    return osv, nvd


async def no_sleep(_delay: float) -> None:
    return None


def run_with_context(
    action: Callable[[ToolContext, RunLedger], Awaitable[T]],
    cache_dir: Path,
    *,
    finding: EnrichedFinding | None = None,
    config: AgentConfig | None = None,
) -> tuple[T, RunLedger]:
    """Build a tool context over mocked HTTP and run ``action`` with a fresh ledger."""

    async def run() -> tuple[T, RunLedger]:
        cache = JsonCache(cache_dir, 3600)
        agent_config = config or AgentConfig()
        async with HttpClient(HTTPConfig(max_retries=1), sleep=no_sleep) as http:
            ctx = ToolContext(
                finding=finding or log4shell(),
                osv=OsvClient(http, cache),
                nvd=NvdClient(http, cache, limiter=RateLimiter(100, 1.0, sleep=no_sleep)),
                http=http,
                policy=UrlPolicy(agent_config.vendor_domains),
                config=agent_config,
            )
            ledger = RunLedger()
            return await action(ctx, ledger), ledger

    return asyncio.run(run())


def page(body: str, content_type: str = "text/html; charset=utf-8", **kw: Any) -> httpx.Response:
    return httpx.Response(200, text=body, headers={"Content-Type": content_type}, **kw)
