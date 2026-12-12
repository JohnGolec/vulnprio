"""Shared async HTTP client: timeouts, a concurrency limit, retries with exponential
backoff, a response size cap and JSON decoding.

``get_text`` fetches a web page for the research agent. It follows redirects itself and
checks every URL, the first and each redirect target, with a caller-supplied policy
before connecting, so a redirect can never lead to a host the policy refuses.

Every failure surfaces as ``SourceError`` so callers can mark a source unavailable
instead of crashing the run.
"""

from __future__ import annotations

import asyncio
import codecs
import contextlib
import json
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from importlib.metadata import version as package_version
from types import TracebackType
from typing import Any

import httpx

from vulnprio.config import HTTPConfig

log = logging.getLogger(__name__)

MAX_RESPONSE_BYTES = 64 * 1024 * 1024
MAX_RETRY_AFTER_SECONDS = 60.0
_RETRY_STATUS = frozenset({429, 500, 502, 503, 504})
_REDIRECT_STATUS = frozenset({301, 302, 303, 307, 308})
MAX_REDIRECTS = 5
TEXT_ACCEPT = "text/html, text/plain;q=0.9, application/json;q=0.8"
TEXT_TYPES = frozenset(
    {"text/html", "application/xhtml+xml", "text/plain", "text/markdown", "application/json"}
)

Sleep = Callable[[float], Awaitable[None]]
# Returns why a URL may not be fetched, or None when it may.
UrlCheck = Callable[[str], str | None]


class SourceError(Exception):
    """A request failed after all retries. The message names the URL, never a body."""


class UrlRefused(SourceError):
    """The URL policy refused a URL (the first one or a redirect target); nothing was sent."""


@dataclass(frozen=True)
class TextResponse:
    url: str  # the final URL, after redirects
    content_type: str
    text: str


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

    async def get_json(
        self,
        url: str,
        *,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        retry_status: frozenset[int] = frozenset(),
    ) -> Any:
        """GET and decode JSON. ``retry_status`` adds statuses to retry, for APIs that
        signal rate limits unusually (NVD answers 403). Header values are never logged."""
        _, _, body = await self._request(
            "GET", url, params=params, headers=headers, retry_status=retry_status
        )
        return _decode(body, f"GET {_short(url)}")

    async def post_json(self, url: str, payload: Any) -> Any:
        _, _, body = await self._request("POST", url, json=payload)
        return _decode(body, f"POST {_short(url)}")

    async def get_text(
        self, url: str, *, allow: UrlCheck, max_bytes: int, max_redirects: int = MAX_REDIRECTS
    ) -> TextResponse:
        """GET a text page, following redirects only to URLs ``allow`` accepts.

        Raises UrlRefused when the first URL or any redirect target is refused (before
        connecting to it), and SourceError for other failures, including content types
        outside TEXT_TYPES and pages over ``max_bytes``.
        """
        current = url
        for _hop in range(max_redirects + 1):
            problem = allow(current)
            if problem is not None:
                raise UrlRefused(f"{_short(current)}: {problem}")
            status, headers, body = await self._request(
                "GET",
                current,
                headers={"Accept": TEXT_ACCEPT},
                follow_redirects=False,
                redirects_ok=True,
                max_bytes=max_bytes,
            )
            if status in _REDIRECT_STATUS:
                location = headers.get("Location", "")
                if not location:
                    raise SourceError(f"GET {_short(current)}: redirect without a Location")
                try:
                    current = str(httpx.URL(current).join(location))
                except (httpx.InvalidURL, ValueError):
                    raise SourceError(f"GET {_short(current)}: invalid redirect target") from None
                continue
            if not 200 <= status < 300:
                raise SourceError(f"GET {_short(current)} failed: HTTP {status}")
            content_type, charset = _content_type(headers.get("Content-Type", ""))
            if content_type not in TEXT_TYPES:
                raise SourceError(
                    f"GET {_short(current)}: unsupported content type {content_type or 'none'}"
                )
            return TextResponse(url=current, content_type=content_type, text=_text(body, charset))
        raise SourceError(f"GET {_short(url)}: more than {max_redirects} redirects")

    async def _request(
        self,
        method: str,
        url: str,
        *,
        retry_status: frozenset[int] = frozenset(),
        redirects_ok: bool = False,
        max_bytes: int | None = None,
        **kwargs: Any,
    ) -> tuple[int, httpx.Headers, bytes]:
        label = f"{method} {_short(url)}"
        retryable = _RETRY_STATUS | retry_status
        attempt = 0
        while True:
            retry_after: float | None = None
            try:
                async with self._semaphore:
                    status, headers, body = await self._send(
                        method, url, max_bytes=max_bytes, **kwargs
                    )
            except httpx.TransportError as exc:  # timeouts, connection and protocol errors
                problem = f"{type(exc).__name__}"
            except httpx.HTTPError as exc:  # too many redirects, decoding errors: not retryable
                raise SourceError(f"{label} failed: {type(exc).__name__}") from None
            else:
                if 200 <= status < 300 or (redirects_ok and status in _REDIRECT_STATUS):
                    log.debug("%s -> %d (%d bytes)", label, status, len(body))
                    return status, headers, body
                if status not in retryable:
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

    async def _send(
        self, method: str, url: str, *, max_bytes: int | None = None, **kwargs: Any
    ) -> tuple[int, httpx.Headers, bytes]:
        limit = MAX_RESPONSE_BYTES if max_bytes is None else min(max_bytes, MAX_RESPONSE_BYTES)
        async with self._client.stream(method, url, **kwargs) as response:
            declared = response.headers.get("Content-Length", "")
            if declared.isdigit() and int(declared) > limit:
                raise SourceError(f"{method} {_short(url)}: response too large")
            chunks: list[bytes] = []
            size = 0
            async for chunk in response.aiter_bytes():
                size += len(chunk)
                if size > limit:
                    raise SourceError(f"{method} {_short(url)}: response too large")
                chunks.append(chunk)
            return response.status_code, response.headers, b"".join(chunks)


def _decode(body: bytes, label: str) -> Any:
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        raise SourceError(f"{label}: response is not valid JSON") from None


def _content_type(header: str) -> tuple[str, str | None]:
    """Split a Content-Type header into the lowercase media type and the charset, if any."""
    media, _, params = header.partition(";")
    charset = None
    for param in params.split(";"):
        name, _, value = param.partition("=")
        if name.strip().lower() == "charset":
            charset = value.strip().strip('"').lower() or None
    return media.strip().lower(), charset


def _text(body: bytes, charset: str | None) -> str:
    encoding = "utf-8"
    if charset:
        with contextlib.suppress(LookupError):
            encoding = codecs.lookup(charset).name
    return body.decode(encoding, errors="replace")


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
