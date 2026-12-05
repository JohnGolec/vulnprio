"""FIRST EPSS scores: the probability that a CVE is exploited in the next 30 days.

GET https://api.first.org/data/v1/epss?cve=CVE-a,CVE-b,...

The API silently returns zero results (HTTP 200) once the ``cve`` parameter passes
about 2,000 characters, which is roughly 142 CVEs. Batches are therefore capped by
parameter length as well as by count, and offset pagination is followed as a backstop.

Each CVE is cached on its own, including "no score", so repeat runs make no requests.
"""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from vulnprio.models import EpssScore, SourceStatus
from vulnprio.sources.cache import JsonCache
from vulnprio.sources.http import HttpClient, SourceError

log = logging.getLogger(__name__)

EPSS_API = "https://api.first.org/data/v1/epss"
SOURCE_NAME = "FIRST EPSS"
CACHE_NAMESPACE = "epss"
MAX_PER_REQUEST = 100
MAX_PARAM_CHARS = 1900  # below the ~2,000 characters where results silently vanish
MAX_PAGES = 10

_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,19}$")


class _Item(BaseModel):
    model_config = ConfigDict(extra="ignore")

    cve: str
    epss: float = Field(ge=0.0, le=1.0)  # the API sends these as decimal strings
    percentile: float = Field(ge=0.0, le=1.0)
    date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")


class _Response(BaseModel):
    model_config = ConfigDict(extra="ignore")

    total: int = Field(ge=0)
    offset: int = Field(default=0, ge=0)
    data: list[_Item] = Field(default_factory=list)


@dataclass(frozen=True)
class EpssResult:
    scores: dict[str, EpssScore]  # CVEs with a score
    unavailable: frozenset[str]  # CVEs whose lookup failed with nothing cached
    status: SourceStatus


class EpssClient:
    def __init__(self, http: HttpClient, cache: JsonCache, *, base_url: str = EPSS_API) -> None:
        self._http = http
        self._cache = cache
        self._url = base_url

    async def lookup(self, cve_ids: Iterable[str]) -> EpssResult:
        wanted = sorted({c for c in cve_ids if _CVE_ID.match(c)})
        scores: dict[str, EpssScore] = {}
        unavailable: set[str] = set()
        oldest: float | None = None
        stale = 0
        problems: list[str] = []

        def use(cve: str, value: Any, stored_at: float) -> bool:
            nonlocal oldest
            parsed = _from_cache(cve, value)
            if parsed is None:
                return False
            if isinstance(parsed, EpssScore):
                scores[cve] = parsed
            oldest = stored_at if oldest is None else min(oldest, stored_at)
            return True

        pending = []
        for cve in wanted:
            entry = self._cache.get(CACHE_NAMESPACE, cve)
            if not (entry and use(cve, entry.value, entry.stored_at)):
                pending.append(cve)

        batches = _batches(pending)
        results = await asyncio.gather(*(self._fetch(batch) for batch in batches))
        for batch, result in zip(batches, results, strict=True):
            if isinstance(result, SourceError):
                problems.append(str(result))
                for cve in batch:
                    entry = self._cache.get(CACHE_NAMESPACE, cve, allow_stale=True)
                    if entry and use(cve, entry.value, entry.stored_at):
                        stale += 1
                    else:
                        unavailable.add(cve)
                continue
            for cve in batch:
                item = result.get(cve)
                if item is None:
                    # Nearly every published CVE has a score, so an all-empty batch more
                    # likely means a silent API problem: do not cache "no score" then.
                    if result:
                        self._cache.set(CACHE_NAMESPACE, cve, {"missing": True})
                    continue
                value = {"epss": item.epss, "percentile": item.percentile, "date": item.date}
                use(cve, value, self._cache.set(CACHE_NAMESPACE, cve, value))

        notes = []
        if stale:
            notes.append(f"network failed; used {stale} stale cache entries")
        if unavailable:
            notes.append(f"no score available for {len(unavailable)} CVEs")
        notes.extend(problems[:3])
        dates = sorted({s.score_date for s in scores.values()})
        status = SourceStatus(
            name=SOURCE_NAME,
            available=not unavailable,
            as_of=datetime.fromtimestamp(oldest if oldest is not None else self._cache.now(), UTC),
            version=f"scores dated {dates[-1]}" if dates else "",
            detail="; ".join(notes),
        )
        return EpssResult(scores=scores, unavailable=frozenset(unavailable), status=status)

    async def _fetch(self, batch: list[str]) -> dict[str, _Item] | SourceError:
        """Return {cve: item} for one batch, or the error (gathered, so never raised)."""
        items: dict[str, _Item] = {}
        offset = 0
        requested = set(batch)
        try:
            for _page in range(MAX_PAGES):
                params = {"cve": ",".join(batch), "limit": str(MAX_PER_REQUEST)}
                if offset:
                    params["offset"] = str(offset)
                raw = await self._http.get_json(self._url, params=params)
                try:
                    response = _Response.model_validate(raw)
                except ValidationError:
                    raise SourceError("EPSS: unexpected response shape") from None
                for item in response.data:
                    if item.cve in requested:  # ignore anything we did not ask about
                        items[item.cve] = item
                offset = response.offset + len(response.data)
                if not response.data or offset >= response.total:
                    return items
            raise SourceError(f"EPSS: more than {MAX_PAGES} pages of results")
        except SourceError as exc:
            return exc


def _batches(cves: list[str]) -> list[list[str]]:
    batches: list[list[str]] = []
    current: list[str] = []
    length = 0
    for cve in cves:
        extra = len(cve) + (1 if current else 0)
        if current and (len(current) >= MAX_PER_REQUEST or length + extra > MAX_PARAM_CHARS):
            batches.append(current)
            current, length, extra = [], 0, len(cve)
        current.append(cve)
        length += extra
    if current:
        batches.append(current)
    return batches


def _from_cache(cve: str, value: Any) -> EpssScore | bool | None:
    """EpssScore for a score, True for a cached "no score", None if the entry is invalid."""
    if value == {"missing": True}:
        return True
    try:
        item = _Item.model_validate({"cve": cve, **value}) if isinstance(value, dict) else None
    except ValidationError:
        return None
    if item is None:
        return None
    return EpssScore(
        cve_id=cve, probability=item.epss, percentile=item.percentile, score_date=item.date
    )
