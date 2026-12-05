"""CISA Known Exploited Vulnerabilities (KEV) catalog.

The whole feed (about 2 MB) is downloaded once, cached, and searched locally. The feed
is validated on its own terms: an invalid catalog is a source failure, while a single
invalid entry is skipped and counted.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from vulnprio.models import KevEntry, SourceStatus
from vulnprio.sources.cache import JsonCache
from vulnprio.sources.http import HttpClient, SourceError

log = logging.getLogger(__name__)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
SOURCE_NAME = "CISA KEV"
CACHE_NAMESPACE = "kev"
CACHE_KEY = "feed"

_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,19}$")


class _Entry(BaseModel):
    model_config = ConfigDict(extra="ignore")

    cveID: str = Field(pattern=_CVE_ID.pattern)
    dateAdded: date
    dueDate: date | None = None
    knownRansomwareCampaignUse: str = "Unknown"
    vulnerabilityName: str = ""


class _Catalog(BaseModel):
    model_config = ConfigDict(extra="ignore")

    catalogVersion: str
    dateReleased: str
    vulnerabilities: list[dict[str, Any]]


@dataclass(frozen=True)
class KevResult:
    entries: dict[str, KevEntry]
    available: bool
    status: SourceStatus


async def load_kev(http: HttpClient, cache: JsonCache, *, url: str = KEV_URL) -> KevResult:
    fresh = cache.get(CACHE_NAMESPACE, CACHE_KEY)
    if fresh is not None and (parsed := _parse(fresh.value)) is not None:
        return _result(*parsed, stored_at=fresh.stored_at, note="")

    try:
        raw = await http.get_json(url)
        parsed = _parse(raw)
        if parsed is None:
            raise SourceError("CISA KEV: unexpected feed format")
    except SourceError as exc:
        stale = cache.get(CACHE_NAMESPACE, CACHE_KEY, allow_stale=True)
        if stale is not None and (old := _parse(stale.value)) is not None:
            return _result(*old, stored_at=stale.stored_at, note=f"{exc}; used stale cache")
        return KevResult(
            entries={},
            available=False,
            status=SourceStatus(name=SOURCE_NAME, available=False, detail=str(exc)),
        )
    stored_at = cache.set(CACHE_NAMESPACE, CACHE_KEY, raw)
    return _result(*parsed, stored_at=stored_at, note="")


def _parse(raw: Any) -> tuple[_Catalog, dict[str, KevEntry], int] | None:
    try:
        catalog = _Catalog.model_validate(raw)
    except (ValidationError, RecursionError):
        return None
    entries: dict[str, KevEntry] = {}
    invalid = 0
    for item in catalog.vulnerabilities:
        try:
            entry = _Entry.model_validate(item)
        except ValidationError:
            invalid += 1
            continue
        entries[entry.cveID] = KevEntry(
            cve_id=entry.cveID,
            date_added=entry.dateAdded,
            due_date=entry.dueDate,
            ransomware_use=entry.knownRansomwareCampaignUse.strip().lower() == "known",
            name=entry.vulnerabilityName[:200],
        )
    return catalog, entries, invalid


def _result(
    catalog: _Catalog, entries: dict[str, KevEntry], invalid: int, *, stored_at: float, note: str
) -> KevResult:
    notes = [note] if note else []
    if invalid:
        notes.append(f"skipped {invalid} malformed catalog entries")
    status = SourceStatus(
        name=SOURCE_NAME,
        available=True,
        as_of=datetime.fromtimestamp(stored_at, UTC),
        version=f"catalog {catalog.catalogVersion[:40]}",
        detail="; ".join(notes),
    )
    return KevResult(entries=entries, available=True, status=status)
