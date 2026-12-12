"""The research agent's four read-only tools, and the one function that dispatches them.

Guardrails enforced here:
1. Only the tools in TOOLS can run; any other name, or arguments that do not match the
   tool's schema, is refused without side effects. The tools are bound to the finding
   being researched: fetch_advisory, fetch_nvd and check_kev take no arguments, so the
   model cannot point them at another vulnerability.
2. fetch_reference only fetches a URL that fetch_advisory or fetch_nvd listed in this run,
   only on an allowlisted domain (UrlPolicy), and checks every redirect target before
   following it. The model cannot invent URLs or be talked into fetching one by text
   inside a page.
3. All text from advisories, NVD and fetched pages is third-party data: it is bounded,
   neutralized and wrapped in untrusted-text markers (explain.wrap_untrusted).
4. A tool never raises: failures become a result the model sees and the log records.
5. Each call is logged at DEBUG level (shown with --verbose) as tool, URL and status.
   Page text and prompts are never logged.

The ledger records what each run has seen and fetched; validation later accepts only
evidence URLs the run fetched.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Generic, TypeVar

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from vulnprio.config import AgentConfig
from vulnprio.explain import wrap_untrusted
from vulnprio.models import DataState, EnrichedFinding
from vulnprio.parsers.common import printable
from vulnprio.sources.http import HttpClient, SourceError, UrlRefused
from vulnprio.sources.nvd import NvdClient
from vulnprio.sources.osv import OsvClient

from .text import html_to_text
from .urls import MAX_URL_CHARS, UrlPolicy, host_of

log = logging.getLogger(__name__)

TOOL_OPEN = "<<<UNTRUSTED_TOOL_OUTPUT>>>"
TOOL_CLOSE = "<<<END_UNTRUSTED_TOOL_OUTPUT>>>"
KEV_CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
MAX_SOURCE_OUTPUT_CHARS = 8000  # fetch_advisory and fetch_nvd output
MAX_LISTED_REFERENCES = 40
MAX_DETAILS_CHARS = 1500

# Labels that mark a reference as exploit evidence.
EXPLOIT_LABELS = frozenset({"NVD:Exploit", "OSV:EVIDENCE"})
EXPLOIT_DOMAINS = ("exploit-db.com",)


class ToolName(StrEnum):
    FETCH_ADVISORY = "fetch_advisory"
    FETCH_NVD = "fetch_nvd"
    CHECK_KEV = "check_kev"
    FETCH_REFERENCE = "fetch_reference"


# --- Context, ledger, results --------------------------------------------------------------


@dataclass(frozen=True)
class ToolContext:
    """Everything the tools may use: the finding and read-only clients."""

    finding: EnrichedFinding
    osv: OsvClient
    nvd: NvdClient
    http: HttpClient
    policy: UrlPolicy
    config: AgentConfig

    @property
    def label(self) -> str:
        advisory = self.finding.match.advisory
        return advisory.cve_id or advisory.id


@dataclass(frozen=True)
class ToolCall:
    """One logged call: safe to show (no page text)."""

    tool: str
    url: str | None
    status: str


@dataclass
class RunLedger:
    """What one finding's run has seen and fetched."""

    references: dict[str, set[str]] = field(default_factory=dict)  # listed URL -> labels
    fetched: dict[str, set[str]] = field(default_factory=dict)  # fetched URL -> labels
    calls: list[ToolCall] = field(default_factory=list)

    def add_reference(self, url: str, label: str) -> None:
        self.references.setdefault(normalize_url(url), set()).add(label)

    def mark_fetched(self, url: str, labels: set[str] | None = None) -> None:
        self.fetched.setdefault(normalize_url(url), set()).update(labels or set())

    def was_fetched(self, url: str) -> bool:
        return normalize_url(url) in self.fetched

    def saw_exploit_signal(self) -> bool:
        """An exploit reference was listed (NVD Exploit tag, OSV EVIDENCE, an exploit-db
        link) or fetched in this run."""
        listed = (*self.references.items(), *self.fetched.items())
        return any(labels & EXPLOIT_LABELS or _on_exploit_domain(url) for url, labels in listed)

    def succeeded(self, tool: str) -> bool:
        return any(c.tool == tool and c.status == "ok" for c in self.calls)

    def is_exploit_url(self, url: str) -> bool:
        """A fetched URL that NVD tags "Exploit", OSV types EVIDENCE, or is on exploit-db."""
        key = normalize_url(url)
        if key not in self.fetched:
            return False
        return bool(self.fetched[key] & EXPLOIT_LABELS) or _on_exploit_domain(key)


def _on_exploit_domain(url: str) -> bool:
    try:
        host = host_of(httpx.URL(url))
    except (httpx.InvalidURL, ValueError):
        return False
    return any(host == d or host.endswith("." + d) for d in EXPLOIT_DOMAINS)


@dataclass(frozen=True)
class ToolResult:
    tool: str
    ok: bool
    status: str  # "ok", "refused: ..." or "error: ...": short and safe to log
    content: str  # what the model sees
    url: str | None = None


def normalize_url(url: str) -> str:
    """One spelling per URL, so listed and requested URLs compare equal."""
    url = url.strip()
    try:
        return str(httpx.URL(url))
    except (httpx.InvalidURL, ValueError, TypeError):
        return url


def _wrap(text: str, limit: int) -> str:
    return wrap_untrusted(text, limit, open_marker=TOOL_OPEN, close_marker=TOOL_CLOSE)


# --- Argument schemas -----------------------------------------------------------------------


class NoArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class FetchReferenceArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    url: str = Field(min_length=1, max_length=MAX_URL_CHARS)


# --- The tools ------------------------------------------------------------------------------


async def fetch_advisory(ctx: ToolContext, ledger: RunLedger, _args: NoArgs) -> ToolResult:
    advisory = ctx.finding.match.advisory
    record = await ctx.osv.get_record(advisory.id)
    ledger.mark_fetched(advisory.url)
    refs = [(r.type.upper() or "WEB", r.url) for r in record.references if r.url]
    for kind, url in refs:
        ledger.add_reference(url, f"OSV:{kind}")
    refs.sort(key=lambda r: (r[0] != "EVIDENCE", r[0] == "PACKAGE"))
    lines = [f"OSV advisory {record.id} (aliases: {', '.join(record.aliases) or 'none'})"]
    if record.summary:
        lines.append(f"Summary: {record.summary}")
    lines.append(f"References ({len(refs)}; type, URL):")
    lines.extend(f"- [{kind}] {url}" for kind, url in refs[:MAX_LISTED_REFERENCES])
    if len(refs) > MAX_LISTED_REFERENCES:
        lines.append(f"- ... {len(refs) - MAX_LISTED_REFERENCES} more not shown")
    if record.details:
        lines.append(f"Details: {record.details[:MAX_DETAILS_CHARS]}")
    return ToolResult(
        tool=ToolName.FETCH_ADVISORY,
        ok=True,
        status="ok",
        content=_wrap("\n".join(lines), MAX_SOURCE_OUTPUT_CHARS),
        url=advisory.url,
    )


async def fetch_nvd(ctx: ToolContext, ledger: RunLedger, _args: NoArgs) -> ToolResult:
    cve = ctx.finding.match.advisory.cve_id
    if cve is None:
        return ToolResult(
            tool=ToolName.FETCH_NVD,
            ok=False,
            status="error: the finding has no CVE id",
            content="This finding has no CVE id, so NVD has no record to look up.",
        )
    record = await ctx.nvd.lookup(cve)
    if record is None:
        return ToolResult(
            tool=ToolName.FETCH_NVD, ok=True, status="ok", content=f"NVD has no record for {cve}."
        )
    ledger.mark_fetched(record.url)
    refs = []
    for ref in record.references:
        labels = [f"NVD:{t}" for t in ref.tags] or ["NVD"]
        for label in labels:
            ledger.add_reference(ref.url, label)
        refs.append((ref.url, ref.tags))
    refs.sort(key=lambda r: "Exploit" not in r[1])
    lines = [f"NVD record {record.cve_id} (status: {record.status or 'unknown'})"]
    lines.append(f"References ({len(refs)}; URL and NVD tags):")
    lines.extend(
        f"- {url} [{', '.join(tags) or 'no tags'}]" for url, tags in refs[:MAX_LISTED_REFERENCES]
    )
    if len(refs) > MAX_LISTED_REFERENCES:
        lines.append(f"- ... {len(refs) - MAX_LISTED_REFERENCES} more not shown")
    return ToolResult(
        tool=ToolName.FETCH_NVD,
        ok=True,
        status="ok",
        content=_wrap("\n".join(lines), MAX_SOURCE_OUTPUT_CHARS),
        url=record.url,
    )


async def check_kev(ctx: ToolContext, ledger: RunLedger, _args: NoArgs) -> ToolResult:
    """Reads the KEV data the scan already loaded; no network."""
    f = ctx.finding
    cve = f.match.advisory.cve_id
    if f.kev_state is DataState.PRESENT and f.kev is not None:
        ledger.mark_fetched(KEV_CATALOG_URL, {"KEV"})
        kev = f.kev
        text = (
            f"{kev.cve_id} is in the CISA KEV catalog: added {kev.date_added.isoformat()}"
            + (f", due {kev.due_date.isoformat()}" if kev.due_date else "")
            + f", known ransomware use: {'yes' if kev.ransomware_use else 'no'}"
            + (f", name: {kev.name}" if kev.name else "")
            + f". Catalog: {KEV_CATALOG_URL}"
        )
        return ToolResult(
            tool=ToolName.CHECK_KEV, ok=True, status="ok", content=_wrap(text, 1000), url=None
        )
    if f.kev_state is DataState.NOT_FOUND:
        text = f"{cve} is not in the CISA KEV catalog."
    elif f.kev_state is DataState.NO_CVE:
        text = "This finding has no CVE id, so KEV cannot list it."
    else:
        return ToolResult(
            tool=ToolName.CHECK_KEV,
            ok=False,
            status="error: KEV data was unavailable in this scan",
            content="KEV data was unavailable in this scan; KEV status is unknown.",
        )
    return ToolResult(tool=ToolName.CHECK_KEV, ok=True, status="ok", content=text)


async def fetch_reference(
    ctx: ToolContext, ledger: RunLedger, args: FetchReferenceArgs
) -> ToolResult:
    url = normalize_url(args.url)
    if url not in ledger.references:
        return _refused(
            ToolName.FETCH_REFERENCE,
            url,
            "not a reference listed by fetch_advisory or fetch_nvd in this run",
        )
    problem = ctx.policy.check(url)
    if problem is not None:
        return _refused(ToolName.FETCH_REFERENCE, url, problem)
    if ledger.was_fetched(url):
        return _refused(ToolName.FETCH_REFERENCE, url, "already fetched in this run")
    try:
        page = await ctx.http.get_text(
            url, allow=ctx.policy.check, max_bytes=ctx.config.max_reference_kb * 1024
        )
    except UrlRefused as exc:
        return _refused(ToolName.FETCH_REFERENCE, url, f"redirect refused: {exc}")
    labels = ledger.references[url]
    ledger.mark_fetched(url, labels)
    ledger.mark_fetched(page.url, labels)
    is_html = page.content_type in ("text/html", "application/xhtml+xml")
    text = html_to_text(page.text) if is_html else page.text
    body = f"Page {page.url} ({page.content_type}):\n{text}"
    return ToolResult(
        tool=ToolName.FETCH_REFERENCE,
        ok=True,
        status="ok",
        content=_wrap(body, ctx.config.max_reference_chars),
        url=page.url,
    )


def _refused(tool: str, url: str | None, reason: str) -> ToolResult:
    return ToolResult(
        tool=tool, ok=False, status=f"refused: {reason}", content=f"Refused: {reason}.", url=url
    )


# --- Registry and dispatch ------------------------------------------------------------------

A = TypeVar("A", bound=BaseModel)


@dataclass(frozen=True)
class ToolSpec(Generic[A]):
    name: str
    description: str
    args_model: type[A]
    run: Callable[[ToolContext, RunLedger, A], Awaitable[ToolResult]]


TOOLS: Mapping[str, ToolSpec[Any]] = MappingProxyType(
    {
        ToolName.FETCH_ADVISORY: ToolSpec(
            ToolName.FETCH_ADVISORY,
            "The OSV advisory for this finding: summary, details and reference URLs with "
            "their types (EVIDENCE marks exploit or proof-of-concept references).",
            NoArgs,
            fetch_advisory,
        ),
        ToolName.FETCH_NVD: ToolSpec(
            ToolName.FETCH_NVD,
            "NVD's reference URLs for this finding's CVE, with NVD tags such as Exploit.",
            NoArgs,
            fetch_nvd,
        ),
        ToolName.CHECK_KEV: ToolSpec(
            ToolName.CHECK_KEV,
            "Whether this finding's CVE is in the CISA Known Exploited Vulnerabilities catalog.",
            NoArgs,
            check_kev,
        ),
        ToolName.FETCH_REFERENCE: ToolSpec(
            ToolName.FETCH_REFERENCE,
            "The text of one reference URL that fetch_advisory or fetch_nvd listed. Only "
            "github.com, exploit-db.com, nvd.nist.gov, cisa.gov and configured vendor "
            "domains are allowed.",
            FetchReferenceArgs,
            fetch_reference,
        ),
    }
)


async def call_tool(
    name: str, args: Mapping[str, Any] | None, ctx: ToolContext, ledger: RunLedger
) -> ToolResult:
    """Run one tool call from the model. Never raises."""
    spec = TOOLS.get(name)
    raw_url = args.get("url") if isinstance(args, Mapping) else None
    url = raw_url if isinstance(raw_url, str) else None
    if spec is None:
        result = _refused(printable(name, 64), url, "unknown tool")
    else:
        try:
            parsed = spec.args_model.model_validate(dict(args or {}))
        except ValidationError:
            result = _refused(spec.name, url, "invalid arguments")
        else:
            try:
                result = await spec.run(ctx, ledger, parsed)
            except SourceError as exc:
                result = ToolResult(
                    tool=spec.name, ok=False, status=f"error: {exc}", content=f"Failed: {exc}."
                )
            except Exception as exc:  # a tool bug must not stop the scan
                log.debug("agent tool %s crashed", spec.name, exc_info=True)
                result = ToolResult(
                    tool=spec.name,
                    ok=False,
                    status=f"error: internal error ({type(exc).__name__})",
                    content="Failed: internal error.",
                )
    shown_url = result.url or url
    call = ToolCall(
        tool=result.tool,
        url=printable(shown_url, 200) if shown_url else None,
        status=printable(result.status, 200),
    )
    ledger.calls.append(call)
    log.debug("agent %s: %s %s -> %s", ctx.label, call.tool, call.url or "-", call.status)
    return result
