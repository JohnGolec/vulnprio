"""NVD (National Vulnerability Database) references for one CVE, for the research agent.

GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-... returns the CVE record,
whose ``references`` carry NVD's tags, for example "Exploit" or "Third Party Advisory".
Only the id, status and references are kept and cached; the rest of the record is not
needed.

Rate limits: NVD allows 5 requests per 30 seconds without an API key and 50 with one, and
answers 403 (not 429) when a client goes over. Requests are throttled to the applicable
limit, and 403 is retried with backoff. The optional key (NVD_API_KEY) is sent in the
``apiKey`` header and never logged.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from vulnprio.parsers.common import printable
from vulnprio.sources.cache import JsonCache
from vulnprio.sources.http import HttpClient, SourceError
from vulnprio.sources.ratelimit import RateLimiter

log = logging.getLogger(__name__)

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
SOURCE_NAME = "NVD"
CACHE_NAMESPACE = "nvd"
RATE_PERIOD_SECONDS = 30.0
FREE_CALLS_PER_PERIOD = 5
KEY_CALLS_PER_PERIOD = 50
MAX_REFERENCES = 500

_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,19}$")


class NvdReference(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")

    url: str = Field(min_length=1, max_length=2048)
    source: str = ""
    tags: tuple[str, ...] = ()


class NvdRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")

    cve_id: str
    status: str = ""
    references: tuple[NvdReference, ...] = ()

    @property
    def url(self) -> str:
        return nvd_detail_url(self.cve_id)


class _Cve(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    vulnStatus: str = ""
    references: list[dict[str, Any]] = Field(default_factory=list)


class _Item(BaseModel):
    model_config = ConfigDict(extra="ignore")

    cve: _Cve


class _Response(BaseModel):
    model_config = ConfigDict(extra="ignore")

    totalResults: int
    vulnerabilities: list[_Item] = Field(default_factory=list)


def nvd_detail_url(cve_id: str) -> str:
    return f"https://nvd.nist.gov/vuln/detail/{cve_id}"


def is_cve_id(value: str) -> bool:
    return bool(_CVE_ID.match(value))


class NvdClient:
    def __init__(
        self,
        http: HttpClient,
        cache: JsonCache,
        *,
        api_key: str | None = None,
        base_url: str = NVD_API,
        limiter: RateLimiter | None = None,
    ) -> None:
        self._http = http
        self._cache = cache
        self._api_key = api_key
        self._base = base_url
        calls = KEY_CALLS_PER_PERIOD if api_key else FREE_CALLS_PER_PERIOD
        self._limiter = limiter or RateLimiter(calls, RATE_PERIOD_SECONDS)

    @property
    def uses_api_key(self) -> bool:
        return self._api_key is not None

    async def lookup(self, cve_id: str) -> NvdRecord | None:
        """The NVD record for ``cve_id``, or None when NVD has no such CVE.

        Raises SourceError when NVD cannot be reached and nothing usable is cached.
        """
        if not is_cve_id(cve_id):
            raise SourceError(f"NVD: not a CVE id: {printable(cve_id, 64)}")
        fresh = self._cache.get(CACHE_NAMESPACE, cve_id)
        if fresh is not None:
            usable, cached = _from_cache(fresh.value, cve_id)
            if usable:
                return cached

        headers = {"apiKey": self._api_key} if self._api_key else None
        await self._limiter.acquire()
        try:
            raw = await self._http.get_json(
                self._base,
                params={"cveId": cve_id},
                headers=headers,
                retry_status=frozenset({403}),
            )
            record = _parse(raw, cve_id)
        except SourceError as exc:
            stale = self._cache.get(CACHE_NAMESPACE, cve_id, allow_stale=True)
            if stale is not None:
                usable, old = _from_cache(stale.value, cve_id)
                if usable:
                    log.debug("NVD %s: %s; using stale cache", cve_id, exc)
                    return old
            raise
        self._cache.set(CACHE_NAMESPACE, cve_id, _to_cache(record))
        return record


def _parse(raw: Any, cve_id: str) -> NvdRecord | None:
    try:
        response = _Response.model_validate(raw)
    except (ValidationError, RecursionError):
        raise SourceError("NVD: unexpected response shape") from None
    if response.totalResults == 0 or not response.vulnerabilities:
        return None
    cve = response.vulnerabilities[0].cve
    if cve.id != cve_id:
        raise SourceError("NVD: response is for a different CVE")
    references: list[NvdReference] = []
    for item in cve.references[:MAX_REFERENCES]:
        try:
            references.append(NvdReference.model_validate(item))
        except ValidationError:
            continue
    return NvdRecord(cve_id=cve.id, status=cve.vulnStatus[:40], references=tuple(references))


def _to_cache(record: NvdRecord | None) -> dict[str, Any]:
    return {"found": record is not None, "record": record.model_dump() if record else None}


def _from_cache(value: Any, cve_id: str) -> tuple[bool, NvdRecord | None]:
    """(usable, record): record is None for a cached "NVD has no such CVE"."""
    if not isinstance(value, dict) or not isinstance(value.get("found"), bool):
        return False, None
    if not value["found"]:
        return True, None
    try:
        record = NvdRecord.model_validate(value.get("record"))
    except (ValidationError, RecursionError):
        return False, None
    return (True, record) if record.cve_id == cve_id else (False, None)
