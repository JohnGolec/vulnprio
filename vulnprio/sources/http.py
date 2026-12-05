"""Shared async HTTP client: timeouts, a concurrency limit, retries with exponential
backoff, a response size cap and JSON decoding.

Every failure surfaces as ``SourceError`` so callers can mark a source unavailable
instead of crashing the run.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Awaitable, Callable
from importlib.metadata import version as package_version
from types import TracebackType
from typing import Any

import httpx

from vulnprio.config import HTTPConfig

log = logging.getLogger(__name__)

MAX_RESPONSE_BYTES = 64 * 1024 * 1024
MAX_RETRY_AFTER_SECONDS = 60.0
_RETRY_STATUS = {429, 500, 502, 503, 504}

Sleep = Callable[[float], Awaitable[None]]


class SourceError(Exception):
    """A request failed after all retries. The message names the URL, never a body."""


def user_agent() -> str:
    return f"vulnprio/{package_version('vulnprio')}"


class HttpClient:
    def __init__(
        self,
        config: HTTPConfig,
        *,
        client: httpx.AsyncClient | None = None,
        sleep: Sleep = asyncio.sleep,
    ) -> None:
        self._config = config
        self._client = client or httpx.AsyncClient(
            timeout=httpx.Timeout(config.timeout_seconds),
            headers={"User-Agent": user_agent(), "Accept": "application/json"},
            follow_redirects=True,
        )
        self._semaphore = asyncio.Semaphore(config.concurrency)
        self._sleep = sleep

    async def __aenter__(self) -> HttpClient:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self._client.aclose()

    async def get_json(self, url: str, *, params: dict[str, str] | None = None) -> Any:
        return await self._request("GET", url, params=params)

    async def post_json(self, url: str, payload: Any) -> Any:
        return await self._request("POST", url, json=payload)

    async def _request(self, method: str, url: str, **kwargs: Any) -> Any:
        label = f"{method} {_short(url)}"
        attempt = 0
        while True:
            retry_after: float | None = None
            try:
                async with self._semaphore:
                    status, headers, body = await self._send(method, url, **kwargs)
            except httpx.TransportError as exc:  # timeouts, connection and protocol errors
                problem = f"{type(exc).__name__}"
            except httpx.HTTPError as exc:  # too many redirects, decoding errors: not retryable
                raise SourceError(f"{label} failed: {type(exc).__name__}") from None
            else:
                if 200 <= status < 300:
                    log.debug("%s -> %d (%d bytes)", label, status, len(body))
                    return _decode(body, label)
                if status not in _RETRY_STATUS:
                    raise SourceError(f"{label} failed: HTTP {status}")
                problem = f"HTTP {status}"
                retry_after = _retry_after(headers.get("Retry-After"))

            if attempt >= self._config.max_retries:
                raise SourceError(f"{label} failed after {attempt + 1} attempts: {problem}")
            delay = self._config.backoff_base_seconds * (2**attempt)
            if retry_after is not None:
                delay = max(delay, retry_after)
            log.debug("%s: %s; retrying in %.1fs", label, problem, delay)
            await self._sleep(delay)
            attempt += 1

    async def _send(self, method: str, url: str, **kwargs: Any) -> tuple[int, httpx.Headers, bytes]:
        async with self._client.stream(method, url, **kwargs) as response:
            declared = response.headers.get("Content-Length", "")
            if declared.isdigit() and int(declared) > MAX_RESPONSE_BYTES:
                raise SourceError(f"{method} {_short(url)}: response too large")
            chunks: list[bytes] = []
            size = 0
            async for chunk in response.aiter_bytes():
                size += len(chunk)
                if size > MAX_RESPONSE_BYTES:
                    raise SourceError(f"{method} {_short(url)}: response too large")
                chunks.append(chunk)
            return response.status_code, response.headers, b"".join(chunks)


def _decode(body: bytes, label: str) -> Any:
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        raise SourceError(f"{label}: response is not valid JSON") from None


def _retry_after(value: str | None) -> float | None:
    """Seconds from a Retry-After header (delta-seconds form only), capped."""
    if value is None:
        return None
    try:
        seconds = float(value)
    except ValueError:
        return None
    return min(max(seconds, 0.0), MAX_RETRY_AFTER_SECONDS)


def _short(url: str, limit: int = 120) -> str:
    """URLs can carry long CVE lists; keep log lines readable."""
    return url if len(url) <= limit else url[:limit] + "..."
