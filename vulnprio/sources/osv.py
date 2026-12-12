"""OSV.dev lookup: which known vulnerabilities affect each component, and what fixes them.

1. POST /v1/querybatch with one query per component. The response holds only ids and
   modified times, and is paginated per query when large.
2. GET /v1/vulns/{id} for each unique id, in parallel under the HTTP concurrency limit.
3. Per component, merge records that describe the same vulnerability (for example
   GHSA-... and PYSEC-... sharing a CVE alias), pick the CVE id, and find the lowest
   fixed version for the range that holds the installed version.

Batch results are cached per component for the cache TTL. Records are cached per id
and reused while their ``modified`` time matches the batch result. When the network
fails, stale cache entries are used where available and the status says so.
"""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from vulnprio.models import Advisory, Component, Ecosystem, Severity, SourceStatus, VulnMatch
from vulnprio.parsers.common import normalize_pypi_name, printable
from vulnprio.sources.cache import JsonCache
from vulnprio.sources.http import HttpClient, SourceError
from vulnprio.sources.versions import is_prerelease, version_key

log = logging.getLogger(__name__)

OSV_API = "https://api.osv.dev/v1"
SOURCE_NAME = "OSV.dev"
# Not documented; 1000 is the limit the API enforces in practice.
BATCH_SIZE = 1000
MAX_PAGES = 20
MAX_DETAILS_CHARS = 20_000

CACHE_QUERY = "osv-query"
CACHE_VULN = "osv-vuln"

# Ids go into a URL path, so only allow the characters real OSV ids use.
_OSV_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$")
_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
_CVSS_TYPES = ("CVSS_V4", "CVSS_V3", "CVSS_V2")


# --- OSV response models (only the fields we use; everything else is ignored) -------------


class _Model(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)


class _BatchVuln(_Model):
    id: str
    modified: str | None = None


class _BatchResult(_Model):
    vulns: list[_BatchVuln] = Field(default_factory=list)
    next_page_token: str | None = None


class _BatchResponse(_Model):
    results: list[_BatchResult]


class OsvEvent(_Model):
    introduced: str | None = None
    fixed: str | None = None
    last_affected: str | None = None
    limit: str | None = None


class OsvRange(_Model):
    type: str
    events: list[OsvEvent] = Field(default_factory=list)


class OsvPackage(_Model):
    ecosystem: str = ""
    name: str = ""


class OsvSeverity(_Model):
    type: str
    score: str


class OsvAffected(_Model):
    package: OsvPackage | None = None
    ranges: list[OsvRange] = Field(default_factory=list)
    versions: list[str] = Field(default_factory=list)
    severity: list[OsvSeverity] = Field(default_factory=list)


class OsvReference(_Model):
    type: str = ""  # ADVISORY, ARTICLE, EVIDENCE (exploit or proof of concept), FIX, ...
    url: str = ""


class OsvRecord(_Model):
    id: str
    modified: str | None = None
    published: str | None = None
    withdrawn: str | None = None
    aliases: list[str] = Field(default_factory=list)
    summary: str | None = None
    details: str | None = None
    severity: list[OsvSeverity] = Field(default_factory=list)
    affected: list[OsvAffected] = Field(default_factory=list)
    references: list[OsvReference] = Field(default_factory=list)


# --- Result -------------------------------------------------------------------------------


@dataclass(frozen=True)
class OsvResult:
    matches: tuple[VulnMatch, ...]
    status: SourceStatus
    failed_components: tuple[Component, ...] = ()
    withdrawn_skipped: int = 0


@dataclass
class _Tracker:
    """Collects freshness and problems across one lookup."""

    oldest: float | None = None
    used_stale: int = 0
    problems: list[str] = field(default_factory=list)

    def saw(self, stored_at: float) -> None:
        self.oldest = stored_at if self.oldest is None else min(self.oldest, stored_at)


# --- Client -------------------------------------------------------------------------------


class OsvClient:
    def __init__(self, http: HttpClient, cache: JsonCache, *, base_url: str = OSV_API) -> None:
        self._http = http
        self._cache = cache
        self._base = base_url.rstrip("/")

    async def lookup(self, components: Sequence[Component]) -> OsvResult:
        tracker = _Tracker()
        ids_by_component, failed = await self._query(components, tracker)

        wanted: dict[str, str | None] = {}
        for component_refs in ids_by_component.values():
            for ref in component_refs:
                wanted.setdefault(ref.id, ref.modified)
        records = await self._fetch_records(wanted, tracker)

        incomplete = {vuln_id for vuln_id in wanted if vuln_id not in records}
        matches: list[VulnMatch] = []
        withdrawn = 0
        for component in components:
            refs = ids_by_component.get(component.key)
            if refs is None:
                continue
            found: list[OsvRecord] = []
            for ref in refs:
                record = records.get(ref.id)
                if record is None:
                    found.append(OsvRecord(id=ref.id, modified=ref.modified))  # placeholder
                elif record.withdrawn:
                    withdrawn += 1
                else:
                    found.append(record)
            matches.extend(build_matches(component, found, incomplete=incomplete))

        matches.sort(key=lambda m: (m.component.key, m.advisory.cve_id or "", m.advisory.id))
        return OsvResult(
            matches=tuple(matches),
            status=_status(tracker, failed, self._cache.now()),
            failed_components=tuple(failed),
            withdrawn_skipped=withdrawn,
        )

    async def get_record(self, vuln_id: str) -> OsvRecord:
        """One advisory record (with its references), from the cache when possible.

        Used by the research agent; the scan has normally cached the record already.
        Raises SourceError when the record cannot be fetched and nothing is cached.
        """
        if not _valid_id(vuln_id):
            raise SourceError(f"OSV: not an advisory id: {printable(vuln_id, 64)}")
        fresh = self._cache.get(CACHE_VULN, vuln_id)
        if fresh is not None and (record := _parse_record(fresh.value, vuln_id)) is not None:
            return record
        try:
            raw = await self._http.get_json(f"{self._base}/vulns/{vuln_id}")
        except SourceError:
            stale = self._cache.get(CACHE_VULN, vuln_id, allow_stale=True)
            if stale is not None and (old := _parse_record(stale.value, vuln_id)) is not None:
                return old
            raise
        parsed = _parse_record(raw, vuln_id)
        if parsed is None:
            raise SourceError(f"OSV record {vuln_id}: unexpected response shape")
        self._cache.set(CACHE_VULN, vuln_id, raw)
        return parsed

    # -- querybatch --

    async def _query(
        self, components: Sequence[Component], tracker: _Tracker
    ) -> tuple[dict[tuple[str, str, str], list[_BatchVuln]], list[Component]]:
        results: dict[tuple[str, str, str], list[_BatchVuln]] = {}
        pending: list[Component] = []
        for component in components:
            entry = self._cache.get(CACHE_QUERY, _query_key(component))
            refs = _cached_refs(entry.value) if entry else None
            if entry and refs is not None:
                results[component.key] = refs
                tracker.saw(entry.stored_at)
            else:
                pending.append(component)

        failed: list[Component] = []
        for start in range(0, len(pending), BATCH_SIZE):
            chunk = pending[start : start + BATCH_SIZE]
            try:
                fetched = await self._query_chunk(chunk)
            except SourceError as exc:
                tracker.problems.append(str(exc))
                fetched = None
            if fetched is not None:
                now = self._cache.now()
                for component, refs in zip(chunk, fetched, strict=True):
                    results[component.key] = refs
                    self._cache.set(
                        CACHE_QUERY, _query_key(component), [r.model_dump() for r in refs]
                    )
                tracker.saw(now)
                continue
            for component in chunk:  # network failed: fall back to stale cache
                entry = self._cache.get(CACHE_QUERY, _query_key(component), allow_stale=True)
                refs = _cached_refs(entry.value) if entry else None
                if entry and refs is not None:
                    results[component.key] = refs
                    tracker.saw(entry.stored_at)
                    tracker.used_stale += 1
                else:
                    failed.append(component)
        return results, failed

    async def _query_chunk(self, chunk: Sequence[Component]) -> list[list[_BatchVuln]]:
        queries: list[dict[str, Any]] = [_query_body(c) for c in chunk]
        refs: list[list[_BatchVuln]] = [[] for _ in chunk]
        todo = list(range(len(chunk)))
        for _page in range(MAX_PAGES):
            payload = {"queries": [queries[i] for i in todo]}
            raw = await self._http.post_json(f"{self._base}/querybatch", payload)
            try:
                response = _BatchResponse.model_validate(raw)
            except ValidationError:
                raise SourceError("OSV querybatch: unexpected response shape") from None
            if len(response.results) != len(todo):
                raise SourceError("OSV querybatch: result count does not match query count")
            next_todo: list[int] = []
            for index, result in zip(todo, response.results, strict=True):
                refs[index].extend(v for v in result.vulns if _valid_id(v.id))
                if result.next_page_token:
                    queries[index] = {
                        **_query_body(chunk[index]),
                        "page_token": result.next_page_token,
                    }
                    next_todo.append(index)
            if not next_todo:
                return [_dedupe_refs(r) for r in refs]
            todo = next_todo
        raise SourceError(f"OSV querybatch: more than {MAX_PAGES} pages of results")

    # -- vulnerability details --

    async def _fetch_records(
        self, wanted: dict[str, str | None], tracker: _Tracker
    ) -> dict[str, OsvRecord]:
        records: dict[str, OsvRecord] = {}
        to_fetch: list[str] = []
        for vuln_id, modified in sorted(wanted.items()):
            fresh = self._cache.get(CACHE_VULN, vuln_id)  # None if expired or --refresh
            entry = fresh
            if entry is None and not self._cache.refresh:
                entry = self._cache.get(CACHE_VULN, vuln_id, allow_stale=True)
            record = _parse_record(entry.value, vuln_id) if entry else None
            # A record changes only when its "modified" time does, so an expired entry
            # whose time still matches the batch result is as good as a new fetch.
            unchanged = (
                record is not None
                and modified is not None
                and record.modified is not None
                and _same_timestamp(record.modified, modified)
            )
            if entry and record and (fresh or unchanged):
                records[vuln_id] = record
                tracker.saw(entry.stored_at)
            else:
                to_fetch.append(vuln_id)

        async def fetch(vuln_id: str) -> tuple[str, OsvRecord | None, str | None]:
            try:
                raw = await self._http.get_json(f"{self._base}/vulns/{vuln_id}")
            except SourceError as exc:
                return vuln_id, None, str(exc)
            record = _parse_record(raw, vuln_id)
            if record is None:
                return vuln_id, None, f"OSV record {vuln_id}: unexpected response shape"
            self._cache.set(CACHE_VULN, vuln_id, raw)
            return vuln_id, record, None

        results = await asyncio.gather(*(fetch(i) for i in to_fetch))
        failures = 0
        for vuln_id, record, error in results:
            if record is not None:
                records[vuln_id] = record
                tracker.saw(self._cache.now())
                continue
            failures += 1
            log.debug("%s", error)
            entry = self._cache.get(CACHE_VULN, vuln_id, allow_stale=True)
            stale = _parse_record(entry.value, vuln_id) if entry else None
            if entry and stale:
                records[vuln_id] = stale
                tracker.saw(entry.stored_at)
                tracker.used_stale += 1
        missing = [i for i in wanted if i not in records]
        if failures:
            tracker.problems.append(
                f"{failures} advisory fetches failed; {len(missing)} have no details"
            )
        return records


# --- Matching, merging and fixed versions (pure functions) --------------------------------


def build_matches(
    component: Component, records: Iterable[OsvRecord], *, incomplete: set[str] | None = None
) -> list[VulnMatch]:
    """Merge records that describe the same vulnerability, then build one match per group."""
    incomplete = incomplete or set()
    groups = _group_by_alias(list(records))
    matches: list[VulnMatch] = []
    for group in groups:
        ranked = sorted(group, key=lambda r: _primary_rank(r, component))
        primary = ranked[0]
        ids = {r.id for r in group} | {a for r in group for a in r.aliases if _valid_id(a)}
        cves = sorted(i for i in ids if _CVE_ID.match(i))
        severity = next((s for r in ranked if (s := _severities(r, component))), ())
        fixed = next((f for r in ranked if (f := fixed_version(r, component)) is not None), None)
        summary = next((r.summary.strip() for r in ranked if r.summary and r.summary.strip()), "")
        details = next((r.details.strip() for r in ranked if r.details and r.details.strip()), "")
        published = [r.published for r in group if r.published]
        modified = [r.modified for r in group if r.modified]
        advisory = Advisory(
            id=primary.id,
            aliases=tuple(sorted(ids - {primary.id})),
            cve_id=cves[0] if cves else None,
            summary=summary[:1000],
            details=details[:MAX_DETAILS_CHARS],
            severity=severity,
            published=min(published) if published else None,
            modified=max(modified) if modified else None,
            complete=all(r.id not in incomplete for r in group),
        )
        matches.append(VulnMatch(component=component, advisory=advisory, fixed_version=fixed))
    return matches


def fixed_version(record: OsvRecord, component: Component) -> str | None:
    """The version to upgrade to: the lowest fix above the installed version that no range
    marks as affected, preferring a stable release over a pre-release.

    The search starts with the fix for the range holding the installed version. When no
    range can be shown to contain it, every fix above the installed version is considered.
    Returns None ("no fix available") when there is no usable fix event. When OSV lists
    only a pre-release fix (say 1.10.1rc0), that is returned; callers can check
    ``is_prerelease`` and recommend the first stable release after it.
    """
    ecosystem = component.ecosystem
    installed = version_key(ecosystem, component.version)
    if installed is None:
        return None
    ranges: list[list[tuple[Any, str, str]]] = []
    in_range: list[tuple[Any, str]] = []
    above: list[tuple[Any, str]] = []
    for affected in _affected_for(record, component):
        for rng in affected.ranges:
            if rng.type.upper() not in ("SEMVER", "ECOSYSTEM"):
                continue  # GIT ranges hold commit hashes, not versions
            keyed = _keyed_events(ecosystem, rng.events)
            if keyed is not None:
                ranges.append(keyed)
                fix = _next_fix(keyed, installed)
                if fix is not None:
                    in_range.append(fix)
            for event in rng.events:
                key = version_key(ecosystem, event.fixed) if event.fixed else None
                if event.fixed and key is not None and key > installed:
                    above.append((key, event.fixed))
    if not in_range and not above:
        return None

    def unaffected(candidate: tuple[Any, str]) -> bool:
        return not any(_is_affected(keyed, candidate[0]) for keyed in ranges)

    def stable(candidate: tuple[Any, str]) -> bool:
        return not is_prerelease(ecosystem, candidate[1])

    # In order: a stable fix for the installed version's range; a stable fix from any
    # range that leaves the version unaffected everywhere; then the pre-release fixes.
    for pool in (
        [c for c in in_range if stable(c)],
        [c for c in above if stable(c) and unaffected(c)],
        in_range,
        [c for c in above if unaffected(c)],
        above,
    ):
        if pool:
            return min(pool, key=lambda c: c[0])[1]
    return None


def _keyed_events(
    ecosystem: Ecosystem, events: Sequence[OsvEvent]
) -> list[tuple[Any, str, str]] | None:
    """Events as (key, kind, version) sorted by key, or None if any version cannot be
    ordered (then the range cannot be evaluated safely)."""
    keyed: list[tuple[Any, str, str]] = []
    for event in events:
        for kind in ("introduced", "fixed", "last_affected", "limit"):
            value = getattr(event, kind)
            if value is None:
                continue
            if kind == "limit" and value == "*":
                continue
            key = version_key(ecosystem, value)
            if key is None:
                return None
            keyed.append((key, kind, value))
    return sorted(keyed, key=lambda e: e[0])


def _is_affected(keyed: Sequence[tuple[Any, str, str]], version: Any) -> bool:
    """OSV's range algorithm: is ``version`` inside this range?"""
    limits = [k for k, kind, _ in keyed if kind == "limit"]
    if limits and not any(version < limit for limit in limits):
        return False
    affected = False
    for key, kind, _ in keyed:
        if kind == "introduced" and version >= key:
            affected = True
        elif (kind == "fixed" and version >= key) or (kind == "last_affected" and version > key):
            affected = False
    return affected


def _next_fix(keyed: Sequence[tuple[Any, str, str]], installed: Any) -> tuple[Any, str] | None:
    """If ``installed`` is inside this range, the lowest fix above it."""
    if not _is_affected(keyed, installed):
        return None
    fixes = [(k, v) for k, kind, v in keyed if kind == "fixed" and k > installed]
    return min(fixes, key=lambda f: f[0]) if fixes else None


def _affected_for(record: OsvRecord, component: Component) -> list[OsvAffected]:
    def same(package: OsvPackage | None) -> bool:
        if package is None or package.ecosystem != component.ecosystem.value:
            return False
        if component.ecosystem is Ecosystem.PYPI:
            return normalize_pypi_name(package.name) == component.name
        return package.name == component.name

    return [a for a in record.affected if same(a.package)]


def _severities(record: OsvRecord, component: Component) -> tuple[Severity, ...]:
    """CVSS entries, package-level first (the schema allows either level), newest version first."""
    entries = [s for a in _affected_for(record, component) for s in a.severity] + list(
        record.severity
    )
    cvss = [s for s in entries if s.type in _CVSS_TYPES and s.score.strip()]
    cvss.sort(key=lambda s: _CVSS_TYPES.index(s.type))
    seen: set[tuple[str, str]] = set()
    result: list[Severity] = []
    for s in cvss:
        if (s.type, s.score) not in seen:
            seen.add((s.type, s.score))
            result.append(Severity(type=s.type, score=s.score.strip()[:300]))
    return tuple(result)


def _primary_rank(record: OsvRecord, component: Component) -> tuple[int, int, str]:
    """Prefer records with CVSS data, then GitHub advisories (best summaries), then by id."""
    return (
        0 if _severities(record, component) else 1,
        0 if record.id.startswith("GHSA-") else 1,
        record.id,
    )


def _group_by_alias(records: list[OsvRecord]) -> list[list[OsvRecord]]:
    """Union records that share any identifier (own id or alias)."""
    parent = list(range(len(records)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    owner: dict[str, int] = {}
    for index, record in enumerate(records):
        for ident in [record.id, *record.aliases]:
            if ident in owner:
                parent[find(index)] = find(owner[ident])
            else:
                owner[ident] = index
    groups: dict[int, list[OsvRecord]] = {}
    for index, record in enumerate(records):
        groups.setdefault(find(index), []).append(record)
    return sorted(groups.values(), key=lambda g: min(r.id for r in g))


# --- Helpers ------------------------------------------------------------------------------


def _query_body(component: Component) -> dict[str, Any]:
    return {
        "package": {"name": component.name, "ecosystem": component.ecosystem.value},
        "version": component.version,
    }


def _query_key(component: Component) -> str:
    return "|".join(component.key)


_FRACTION = re.compile(r"\.(\d+)(?=Z$)")


def _same_timestamp(a: str, b: str) -> bool:
    """Compare RFC 3339 times at microsecond precision.

    querybatch truncates ``modified`` to microseconds, while full records keep nanoseconds.
    """

    def micro(value: str) -> str:
        return _FRACTION.sub(lambda m: "." + m.group(1)[:6].ljust(6, "0"), value.strip())

    return micro(a) == micro(b)


def _valid_id(vuln_id: str) -> bool:
    return bool(_OSV_ID.match(vuln_id))


def _dedupe_refs(refs: list[_BatchVuln]) -> list[_BatchVuln]:
    seen: dict[str, _BatchVuln] = {}
    for ref in refs:
        seen.setdefault(ref.id, ref)
    return sorted(seen.values(), key=lambda r: r.id)


def _cached_refs(value: Any) -> list[_BatchVuln] | None:
    if not isinstance(value, list):
        return None
    try:
        refs = [_BatchVuln.model_validate(v) for v in value]
    except ValidationError:
        return None
    return [r for r in refs if _valid_id(r.id)]


def _parse_record(raw: Any, expected_id: str) -> OsvRecord | None:
    try:
        record = OsvRecord.model_validate(raw)
    except (ValidationError, RecursionError):
        return None
    if record.id != expected_id:
        log.debug("OSV record id mismatch: %s", printable(record.id, 100))
        return None
    return record


def _status(tracker: _Tracker, failed: list[Component], now: float) -> SourceStatus:
    oldest = tracker.oldest if tracker.oldest is not None else now
    notes = []
    if tracker.used_stale:
        notes.append(f"network failed; used {tracker.used_stale} stale cache entries")
    if failed:
        notes.append(f"lookup failed for {len(failed)} components")
    notes.extend(tracker.problems)
    return SourceStatus(
        name=SOURCE_NAME,
        available=not failed,
        as_of=datetime.fromtimestamp(oldest, tz=UTC),
        detail="; ".join(notes),
    )
