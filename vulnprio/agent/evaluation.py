"""Evaluate the research agent on fixed cases with known exploit status, offline.

    vulnprio eval-agent            # replay recorded model replies (offline; used in CI)
    vulnprio eval-agent --live     # call the model, save its replies, then score them
    vulnprio eval-agent --compare  # replay every recording and compare the models

Each case in evals/agent/cases.json is a real CVE in a real package, labelled "exploited"
(listed in CISA KEV) or "none" (recent, low EPSS, no known exploit when recorded).
scripts/record_agent_fixtures.py records what the tools would see for each case (the OSV
record, the NVD references, the KEV entry, EPSS and the allowlisted reference pages) into
evals/agent/fixtures/. The eval serves those recordings through an httpx MockTransport, so
the real tools, allowlist, redirect checks and validation all run, but nothing touches the
network. Even --live calls only the model.

Model replies are recorded per case together with a hash of what the model was shown. A
replay whose inputs no longer match the recording (the tools or fixtures changed) is an
error: re-record with --live. Unusable model output (AgentOutputError) and per-finding
timeouts are recorded as steps too, because they are what the model did; a replay gives
the same outcome at once. Only setup failures (AgentModelError) keep a recording from
being saved.

Scores: precision and recall for "exploit found" (weaponized or poc_public), how often an
assessment was rejected by the schema, evidence or consistency checks, invalid tool calls,
fallbacks to "unknown" by cause, tool calls per finding, the API's token counts and (from
live runs) seconds per finding. Missing values show as n/a. The run fails when precision
falls below [agent] eval_min_precision; --compare never fails on scores.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import statistics
import tempfile
import time
from collections import Counter
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, TypeVar

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from vulnprio.config import AgentConfig, Config, Provider, agent_config_for
from vulnprio.explain import finding_key
from vulnprio.models import Component, DataState, Ecosystem, EnrichedFinding, EpssScore, KevEntry
from vulnprio.ollama_client import ModelInfo
from vulnprio.parsers.common import normalize_pypi_name, printable
from vulnprio.scoring import RankedFinding, rank_findings
from vulnprio.sources.cache import JsonCache
from vulnprio.sources.cvss import best_score
from vulnprio.sources.http import HttpClient, user_agent
from vulnprio.sources.nvd import NvdClient
from vulnprio.sources.osv import OsvClient, OsvRecord, build_matches
from vulnprio.sources.ratelimit import RateLimiter

from .models import AgentResult, AgentSource, ExploitMaturity, FallbackCause, IssueKind
from .prompts import ASSESS_SYSTEM, ASSESSMENT_TOOL, PLAN_SYSTEM, tool_schemas
from .protocol import (
    INVALID_TOOL_CALL_KINDS,
    AgentModel,
    AgentModelError,
    AgentOutputError,
    AgentView,
    Finish,
    OutputErrorKind,
    PlanDecision,
    ToolRequest,
    Usage,
)
from .runner import research_findings
from .tools import TOOLS

log = logging.getLogger(__name__)

DEFAULT_DIR = Path("evals/agent")
EXPLOIT_LABELS = frozenset({ExploitMaturity.WEAPONIZED, ExploitMaturity.POC_PUBLIC})
COMPARISON_FILE = "comparison.md"
MAX_HARDWARE_CHARS = 200
T = TypeVar("T")


class EvalError(Exception):
    """The eval cannot run: missing or invalid cases, fixtures or recording."""


# --- Cases and fixtures ---------------------------------------------------------------------


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Case(_Model):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")
    cve: str
    ecosystem: Ecosystem
    package: str
    version: str
    expected: Literal["exploited", "none"]
    note: str = ""


class CaseFile(_Model):
    description: str = ""
    cases: list[Case]


class PageFixture(_Model):
    status: int = 200
    redirect_to: str | None = None
    content_type: str = "text/plain; charset=utf-8"
    text: str = ""


class CaseFixture(_Model):
    case_id: str
    recorded_at: str
    advisory_id: str
    osv_record: dict[str, Any]
    nvd: dict[str, Any]
    kev: KevEntry | None = None
    epss: EpssScore | None = None
    pages: dict[str, PageFixture] = Field(default_factory=dict)


@dataclass(frozen=True)
class EvalCase:
    case: Case
    fixture: CaseFixture
    ranked: RankedFinding


def load_cases(directory: Path) -> list[EvalCase]:
    try:
        case_file = CaseFile.model_validate_json((directory / "cases.json").read_text())
    except (OSError, ValidationError) as exc:
        raise EvalError(f"cannot read {directory / 'cases.json'}: {exc}") from None
    loaded = []
    for case in case_file.cases:
        path = directory / "fixtures" / f"{case.id}.json"
        try:
            fixture = CaseFixture.model_validate_json(path.read_text())
        except (OSError, ValidationError) as exc:
            raise EvalError(
                f"cannot read the fixture for {case.id} ({path}): {exc}. "
                "Record fixtures with scripts/record_agent_fixtures.py."
            ) from None
        loaded.append(EvalCase(case=case, fixture=fixture, ranked=_ranked(case, fixture)))
    if not loaded:
        raise EvalError(f"no cases in {directory / 'cases.json'}")
    return loaded


def _ranked(case: Case, fixture: CaseFixture) -> RankedFinding:
    name = normalize_pypi_name(case.package) if case.ecosystem is Ecosystem.PYPI else case.package
    component = Component(
        name=name,
        version=case.version,
        ecosystem=case.ecosystem,
        purl=f"pkg:generic/{name}@{case.version}",
    )
    record = OsvRecord.model_validate(fixture.osv_record)
    matches = build_matches(component, [record])
    if not matches or matches[0].advisory.cve_id != case.cve:
        raise EvalError(f"{case.id}: the recorded OSV record does not describe {case.cve}")
    match = matches[0]
    finding = EnrichedFinding(
        match=match,
        epss=fixture.epss,
        epss_state=DataState.PRESENT if fixture.epss else DataState.NOT_FOUND,
        kev=fixture.kev,
        kev_state=DataState.PRESENT if fixture.kev else DataState.NOT_FOUND,
        cvss=best_score(match.advisory.severity),
    )
    (ranked,) = rank_findings([finding], Config().scoring)
    return ranked


# --- Offline tool responses -----------------------------------------------------------------


@dataclass
class ReplayServer:
    """Serves recorded OSV, NVD and page responses; records URLs it has no recording for."""

    records: dict[str, dict[str, Any]]
    nvd: dict[str, dict[str, Any]]
    pages: dict[str, PageFixture]
    unrecorded: list[str] = field(default_factory=list)

    @classmethod
    def from_cases(cls, cases: Sequence[EvalCase]) -> ReplayServer:
        pages: dict[str, PageFixture] = {}
        for c in cases:
            pages.update(c.fixture.pages)
        return cls(
            records={c.fixture.advisory_id: c.fixture.osv_record for c in cases},
            nvd={c.case.cve: c.fixture.nvd for c in cases},
            pages=pages,
        )

    def handle(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        if url.host == "api.osv.dev" and url.path.startswith("/v1/vulns/"):
            record = self.records.get(url.path.rsplit("/", 1)[-1])
            if record is not None:
                return httpx.Response(200, json=record)
        elif url.host == "services.nvd.nist.gov":
            empty = {"totalResults": 0, "vulnerabilities": []}
            return httpx.Response(200, json=self.nvd.get(url.params.get("cveId", ""), empty))
        page = self.pages.get(str(url))
        if page is None:
            self.unrecorded.append(str(url))
            return httpx.Response(404, text="not recorded")
        if page.redirect_to:
            return httpx.Response(302, headers={"Location": page.redirect_to})
        if page.status != 200:
            return httpx.Response(page.status)
        return httpx.Response(200, text=page.text, headers={"Content-Type": page.content_type})


# --- Recorded model replies -----------------------------------------------------------------


class StepUsage(_Model):
    input_tokens: int = Field(ge=0)
    output_tokens: int = Field(ge=0)


class RecordedStep(_Model):
    # "timeout" marks a per-finding timeout that struck between model calls.
    kind: Literal["plan", "assess", "timeout"]
    view_sha256: str
    # One of: {"finish": true}; {"call_id", "tool", "args"}; {"raw"}; {"timeout": true};
    # {"output_error", "kind"} (unusable output); {"error"} (setup failure, never saved).
    reply: dict[str, Any]
    usage: StepUsage | None = None  # the API's token counts; absent in older recordings
    seconds: float | None = Field(default=None, ge=0)  # wall time of the call


class RunInfo(_Model):
    """How a recording was made. Older recordings have only the defaults."""

    provider: Provider = Provider.ANTHROPIC
    finding_timeout_seconds: float | None = None  # so a replay times out the same way
    ollama_version: str | None = None
    model_digest: str | None = None
    quantization: str | None = None
    num_ctx: int | None = None
    think: bool | str | None = None  # None: not sent (the model's default) or not known
    temperature: float | None = None
    seed: int | None = None
    hardware: str | None = Field(default=None, max_length=MAX_HARDWARE_CHARS)


class ModelRecording(_Model):
    model: str
    recorded_at: str
    prompts_sha256: str
    cases: dict[str, list[RecordedStep]]
    run: RunInfo = Field(default_factory=RunInfo)

    def errors(self) -> list[str]:
        """Model calls that failed for setup reasons while recording, as "CVE: message"."""
        return [
            f"{cve}: {step.reply['error']}"
            for cve, steps in self.cases.items()
            for step in steps
            if "error" in step.reply
        ]


def prompts_digest() -> str:
    parts = [
        PLAN_SYSTEM,
        ASSESS_SYSTEM,
        json.dumps([tool_schemas(), ASSESSMENT_TOOL], sort_keys=True),
    ]
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()


def view_digest(view: AgentView) -> str:
    data = {
        "finding": view.finding,
        "transcript": [[t.call_id, t.tool, t.args, t.result] for t in view.transcript],
        "max_steps": view.max_steps,
        "citable_urls": list(view.citable_urls),
        "problem": view.problem,
    }
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


class RecordingModel:
    """Wraps the live model and records every reply, per case: answers, unusable output,
    setup failures and timeouts, with token counts and timings."""

    def __init__(self, inner: AgentModel) -> None:
        self.inner = inner
        self.model = inner.model
        self.steps: dict[str, list[RecordedStep]] = {}

    def _add(
        self,
        view: AgentView,
        kind: Literal["plan", "assess"],
        reply: dict[str, Any],
        started: float,
        usage: Usage | None = None,
    ) -> None:
        step = RecordedStep(
            kind=kind,
            view_sha256=view_digest(view),
            reply=reply,
            usage=StepUsage(input_tokens=usage.input_tokens, output_tokens=usage.output_tokens)
            if usage is not None
            else None,
            seconds=round(time.monotonic() - started, 3),
        )
        self.steps.setdefault(str(view.finding["cve_id"]), []).append(step)

    def _usage(self) -> Usage | None:
        usage = getattr(self.inner, "last_usage", None)  # set by the call that just ended
        return usage if isinstance(usage, Usage) else None

    async def _call(
        self, view: AgentView, kind: Literal["plan", "assess"], call: Callable[[], Awaitable[T]]
    ) -> tuple[T, Usage | None, float]:
        started = time.monotonic()
        try:
            result = await call()
        except asyncio.CancelledError:  # the per-finding timeout struck during this call
            self._add(view, kind, {"timeout": True}, started)
            raise
        except AgentOutputError as exc:  # a result: recorded, and the recording is kept
            reply = {"output_error": str(exc), "kind": exc.kind.value}
            self._add(view, kind, reply, started, self._usage())
            raise
        except AgentModelError as exc:  # a setup failure: the recording is not saved
            self._add(view, kind, {"error": str(exc)}, started)
            raise
        return result, self._usage(), started

    async def plan(self, view: AgentView) -> PlanDecision:
        decision, usage, started = await self._call(view, "plan", lambda: self.inner.plan(view))
        if isinstance(decision, Finish):
            self._add(view, "plan", {"finish": True}, started, usage)
        else:
            reply = {"call_id": decision.call_id, "tool": decision.name, "args": decision.args}
            self._add(view, "plan", reply, started, usage)
        return decision

    async def assess(self, view: AgentView) -> str:
        raw, usage, started = await self._call(view, "assess", lambda: self.inner.assess(view))
        self._add(view, "assess", {"raw": raw}, started, usage)
        return raw

    def mark_timeouts(self, timed_out: Sequence[str]) -> None:
        """Record a timeout for each finding whose time ran out between model calls (while
        a tool ran), so that its replay also stops there."""
        for cve in timed_out:
            steps = self.steps.setdefault(cve, [])
            if not steps or not steps[-1].reply.get("timeout"):
                steps.append(RecordedStep(kind="timeout", view_sha256="", reply={"timeout": True}))

    def recording(self, run: RunInfo) -> ModelRecording:
        return ModelRecording(
            model=self.model,
            recorded_at=datetime.now(UTC).strftime("%Y-%m-%d"),
            prompts_sha256=prompts_digest(),
            cases=self.steps,
            run=run,
        )


class ReplayModel:
    """Returns recorded replies in order; any difference from the recording is noted.
    Recorded timeouts and unusable output give the same outcome at once."""

    def __init__(self, recording: ModelRecording) -> None:
        self.model = recording.model
        self._steps = {cve: list(steps) for cve, steps in recording.cases.items()}
        self._next: Counter[str] = Counter()
        self.mismatches: list[str] = []

    def _step(self, view: AgentView, kind: str) -> dict[str, Any]:
        cve = str(view.finding["cve_id"])
        index = self._next[cve]
        self._next[cve] += 1
        steps = self._steps.get(cve, [])
        if index >= len(steps):
            self.mismatches.append(f"{cve}: no recorded reply for {kind} call {index + 1}")
            raise AgentModelError("recording exhausted")
        step = steps[index]
        if step.kind != "timeout" and (step.kind != kind or step.view_sha256 != view_digest(view)):
            self.mismatches.append(f"{cve}: {kind} call {index + 1} saw different inputs")
            raise AgentModelError("recording does not match")
        reply = step.reply
        if reply.get("timeout"):
            raise TimeoutError  # the runner reports it as the per-finding timeout
        if "output_error" in reply:
            try:
                output_kind = OutputErrorKind(str(reply.get("kind")))
            except ValueError:
                self.mismatches.append(f"{cve}: {kind} call {index + 1} has an unknown kind")
                raise AgentModelError("recording does not match") from None
            raise AgentOutputError(str(reply["output_error"]), output_kind)
        if "error" in reply:
            raise AgentModelError(str(reply["error"]))
        return reply

    async def plan(self, view: AgentView) -> PlanDecision:
        reply = self._step(view, "plan")
        if reply.get("finish"):
            return Finish()
        return ToolRequest(
            call_id=str(reply["call_id"]), name=str(reply["tool"]), args=dict(reply["args"])
        )

    async def assess(self, view: AgentView) -> str:
        return str(self._step(view, "assess")["raw"])


# Kept in file names as they are; everything else is escaped as _xx (UTF-8 bytes), so two
# different model names never share a file, even on a case-insensitive file system.
_PLAIN = frozenset("abcdefghijklmnopqrstuvwxyz0123456789.-")


def recording_stem(model: str) -> str:
    stem = "".join(
        ch if ch in _PLAIN else "".join(f"_{b:02x}" for b in ch.encode()) for ch in model
    )
    return "_2e" + stem[1:] if stem.startswith(".") else stem  # no hidden files


def recording_path(directory: Path, model: str) -> Path:
    return directory / "recordings" / f"{recording_stem(model)}.json"


def results_path(directory: Path, model: str) -> Path:
    return directory / "results" / f"{recording_stem(model)}.md"


def load_recording(path: Path) -> ModelRecording:
    try:
        return ModelRecording.model_validate_json(path.read_text())
    except OSError:
        raise EvalError(
            f"no recording at {path}; record one with: vulnprio eval-agent --live"
        ) from None
    except ValidationError as exc:
        raise EvalError(f"invalid recording {path}: {exc}") from None


# --- Metrics ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class CaseMetrics:
    """What one case's recorded model calls show, beyond the label."""

    invalid_tool_calls: int = 0  # unknown tool, bad arguments, or a tool call not parsed
    input_tokens: int | None = None  # None: the recording has no token counts
    output_tokens: int | None = None
    seconds: float | None = None  # time spent in model calls; None: not a live recording


def case_metrics(steps: Sequence[RecordedStep]) -> CaseMetrics:
    invalid = 0
    for step in steps:
        reply = step.reply
        if step.kind == "plan" and "tool" in reply and not _valid_call(reply):
            invalid += 1
        if "output_error" in reply and reply.get("kind") in INVALID_TOOL_CALL_KINDS:
            invalid += 1
    usages = [s.usage for s in steps if s.usage is not None]
    timings = [s.seconds for s in steps if s.seconds is not None]
    return CaseMetrics(
        invalid_tool_calls=invalid,
        input_tokens=sum(u.input_tokens for u in usages) if usages else None,
        output_tokens=sum(u.output_tokens for u in usages) if usages else None,
        seconds=round(sum(timings), 3) if timings else None,
    )


def _valid_call(reply: Mapping[str, Any]) -> bool:
    """Whether call_tool would accept this recorded tool call (the same checks)."""
    spec = TOOLS.get(str(reply.get("tool")))
    args = reply.get("args")
    if spec is None or not isinstance(args, dict):
        return False
    try:
        spec.args_model.model_validate(args)
    except ValidationError:
        return False
    return True


# --- Scoring ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class CaseOutcome:
    case: Case
    result: AgentResult

    @property
    def predicted_exploit(self) -> bool:
        return self.result.assessment.exploit_maturity in EXPLOIT_LABELS

    @property
    def expected_exploit(self) -> bool:
        return self.case.expected == "exploited"


@dataclass(frozen=True)
class EvalReport:
    model: str
    recorded_at: str
    outcomes: tuple[CaseOutcome, ...]
    min_precision: float
    prompts_changed: bool = False
    mismatches: tuple[str, ...] = ()
    unrecorded: tuple[str, ...] = ()
    run: RunInfo = field(default_factory=RunInfo)
    metrics: Mapping[str, CaseMetrics] = field(default_factory=dict)  # by case id

    def case_metrics(self, outcome: CaseOutcome) -> CaseMetrics:
        return self.metrics.get(outcome.case.id, CaseMetrics())

    def _count(self, predicted: bool, expected: bool) -> int:
        return sum(
            1
            for o in self.outcomes
            if o.predicted_exploit is predicted and o.expected_exploit is expected
        )

    @property
    def tp(self) -> int:
        return self._count(True, True)

    @property
    def fp(self) -> int:
        return self._count(True, False)

    @property
    def fn(self) -> int:
        return self._count(False, True)

    @property
    def precision(self) -> float | None:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else None

    @property
    def recall(self) -> float | None:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else None

    @property
    def rejected_cases(self) -> int:
        """Cases where at least one assessment failed the schema, evidence or consistency
        checks (the retry may have passed)."""
        return sum(1 for o in self.outcomes if o.result.issues)

    @property
    def issues_by_kind(self) -> dict[str, int]:
        counts = Counter(i.kind.value for o in self.outcomes for i in o.result.issues)
        return {k.value: counts[k.value] for k in IssueKind}

    @property
    def fell_back(self) -> int:
        return sum(1 for o in self.outcomes if o.result.source is AgentSource.FALLBACK)

    @property
    def fell_back_by_cause(self) -> dict[str, int]:
        """timeout, step_limit, bad_output, rejected_twice, and other (model or agent
        errors), in that order."""
        shown = (
            FallbackCause.TIMEOUT,
            FallbackCause.STEP_LIMIT,
            FallbackCause.BAD_OUTPUT,
            FallbackCause.REJECTED_TWICE,
        )
        counts = Counter(
            o.result.cause if o.result.cause in shown else "other"
            for o in self.outcomes
            if o.result.source is AgentSource.FALLBACK
        )
        return {str(c): counts[c] for c in (*shown, "other")}

    @property
    def invalid_tool_calls(self) -> int:
        return sum(self.case_metrics(o).invalid_tool_calls for o in self.outcomes)

    @property
    def median_tool_calls(self) -> float | None:
        steps = [o.result.steps for o in self.outcomes]
        return statistics.median(steps) if steps else None

    @property
    def input_tokens(self) -> int | None:
        return _total([self.case_metrics(o).input_tokens for o in self.outcomes])

    @property
    def output_tokens(self) -> int | None:
        return _total([self.case_metrics(o).output_tokens for o in self.outcomes])

    @property
    def median_seconds(self) -> float | None:
        values = [self.case_metrics(o).seconds for o in self.outcomes]
        known = [v for v in values if v is not None]
        return statistics.median(known) if known else None

    @property
    def passed(self) -> bool:
        return (
            not self.mismatches
            and self.precision is not None
            and self.precision >= self.min_precision
        )

    def exit_code(self) -> int:
        if self.mismatches:
            return 2
        return 0 if self.passed else 1

    def summary_lines(self) -> list[str]:
        n = len(self.outcomes)
        exploited = sum(1 for o in self.outcomes if o.expected_exploit)
        precision = _ratio(self.precision, self.tp, self.tp + self.fp)
        recall = _ratio(self.recall, self.tp, self.tp + self.fn)
        kinds = ", ".join(f"{v} {k}" for k, v in self.issues_by_kind.items())
        verdict = "PASS" if self.passed else "FAIL"
        lines = [
            f"Model {self.model}, recorded {self.recorded_at}: {n} cases "
            f"({exploited} exploited, {n - exploited} none).",
            f"Exploit found: precision {precision}, recall {recall}.",
            f"Rejected assessments: {self.rejected_cases} of {n} cases "
            f"({_percent(self.rejected_cases, n)}) had one or more ({kinds}); "
            f"{self.fell_back} fell back to unknown ({_percent(self.fell_back, n)}).",
            *self.metric_lines(),
            f"Threshold: precision >= {self.min_precision:g}: {verdict}.",
        ]
        if self.prompts_changed:
            lines.append(
                "Note: the prompts changed since this recording; the replay scores the old "
                "prompts. Re-record with --live."
            )
        if self.mismatches:
            lines.append(
                f"Error: the recording does not match the current inputs "
                f"({len(self.mismatches)} calls); re-record with --live:"
            )
            lines.extend(f"  {m}" for m in self.mismatches[:10])
        if self.unrecorded:
            lines.append(f"Requests with no recorded response: {len(set(self.unrecorded))}.")
        return lines

    def metric_lines(self) -> list[str]:
        by_cause = self.fell_back_by_cause.items()
        causes = ", ".join(f"{v} {k.replace('_', ' ')}" for k, v in by_cause)
        cases_with_invalid = sum(
            1 for o in self.outcomes if self.case_metrics(o).invalid_tool_calls
        )
        lines = [
            f"Invalid tool calls: {self.invalid_tool_calls} "
            f"(in {cases_with_invalid} of {len(self.outcomes)} cases).",
            f"Fell back to unknown, by cause: {causes}.",
            f"Tool calls per finding: median {_number(self.median_tool_calls)}. "
            f"Tokens (the API's counts): {_number(self.input_tokens)} input, "
            f"{_number(self.output_tokens)} output. "
            f"Seconds per finding (live run): median {_number(self.median_seconds)}.",
        ]
        if self.run != RunInfo():
            lines.append("Run: " + "; ".join(f"{k} {v}" for k, v in run_details(self.run)) + ".")
        return lines

    def case_rows(self) -> list[tuple[str, str, str, str, str, str]]:
        rows: list[tuple[str, str, str, str, str, str]] = []
        for o in self.outcomes:
            a = o.result.assessment
            ok = "pass" if o.predicted_exploit is o.expected_exploit else "miss"
            detail = o.result.note or "; ".join(i.message for i in o.result.issues)
            rows.append(
                (
                    o.case.id,
                    o.case.expected,
                    a.exploit_maturity.value,
                    a.confidence.value,
                    ok,
                    detail,
                )
            )
        return rows

    def to_text(self) -> str:
        lines = [*self.summary_lines(), ""]
        lines.extend(
            f"  {case:<22} expected {exp:<9} got {got:<10} ({conf}) {ok}"
            + (f": {detail}" if detail else "")
            for case, exp, got, conf, ok, detail in self.case_rows()
        )
        return "\n".join(lines) + "\n"

    def to_markdown(self) -> str:
        lines = [
            "# Agent eval results",
            "",
            "Regenerate with `vulnprio eval-agent --live`; CI replays the recording with "
            "`vulnprio eval-agent`.",
            "",
        ]
        lines.extend(f"- {line}" for line in self.summary_lines())
        lines += [
            "",
            "| Case | Expected | Got | Confidence | Result | Notes | Tool calls | "
            "Invalid tool calls | Input tokens | Output tokens | Seconds |",
            "|---|---|---|---|---|---|---|---|---|---|---|",
        ]
        for outcome, row in zip(self.outcomes, self.case_rows(), strict=True):
            m = self.case_metrics(outcome)
            extra = (
                str(outcome.result.steps),
                str(m.invalid_tool_calls),
                _number(m.input_tokens),
                _number(m.output_tokens),
                _number(m.seconds),
            )
            lines.append(_table_row((*row, *extra)))
        return "\n".join(lines) + "\n"


def _ratio(value: float | None, numerator: int, denominator: int) -> str:
    return (
        "n/a (no exploit predictions)"
        if value is None
        else f"{value:.2f} ({numerator}/{denominator})"
    )


def _percent(part: int, whole: int) -> str:
    return f"{100 * part / whole:.0f}%" if whole else "0%"


def _total(values: Sequence[int | None]) -> int | None:
    """The sum, or None when no case has a value (never a made-up zero)."""
    known = [v for v in values if v is not None]
    return sum(known) if known else None


def _number(value: float | None) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, int) or float(value).is_integer():
        return f"{int(value):,}"
    return f"{value:,.1f}"


def _table_row(cells: Sequence[str]) -> str:
    return "| " + " | ".join(c.replace("|", "\\|") for c in cells) + " |"


def run_details(run: RunInfo) -> list[tuple[str, str]]:
    """The run's settings for display; n/a where the recording does not say."""

    def shown(value: object) -> str:
        if value is None:
            return "n/a"
        if isinstance(value, bool):
            return str(value).lower()
        return printable(str(value), MAX_HARDWARE_CHARS)

    ollama = run.provider is Provider.OLLAMA
    think = shown(run.think) if run.think is not None or not ollama else "model default"
    digest = run.model_digest
    if digest and re.fullmatch(r"(sha256:)?[0-9a-f]{64}", digest):
        digest = digest[: len(digest) - 64 + 12]  # the first 12 hex digits, as Ollama shows
    return [
        ("provider", run.provider.value),
        ("Ollama", shown(run.ollama_version)),
        ("digest", shown(digest)),
        ("quantization", shown(run.quantization)),
        ("num_ctx", shown(run.num_ctx)),
        ("think", think),
        ("temperature", shown(run.temperature)),
        ("seed", shown(run.seed)),
        ("hardware", shown(run.hardware)),
    ]


# --- Running ---------------------------------------------------------------------------------


async def run_eval(
    directory: Path,
    config: Config,
    *,
    model_name: str,
    provider: Provider = Provider.ANTHROPIC,
    live_model: AgentModel | None = None,
    recording_file: Path | None = None,
    recording: ModelRecording | None = None,
    hardware: str | None = None,
) -> tuple[EvalReport, ModelRecording | None]:
    """Run every case.

    With ``live_model`` the replies are recorded and returned, with the run's settings
    (``provider``, the model details preflight found, and ``hardware`` as given). Otherwise
    they are replayed from ``recording`` or ``recording_file`` (default:
    recordings/<model>.json), with the provider and timeout the recording was made with.
    """
    cases = load_cases(directory)
    server = ReplayServer.from_cases(cases)
    recorder: RecordingModel | None = None
    replay: ReplayModel | None = None
    if live_model is not None:
        agent_config = agent_config_for(config, provider)
        recorder = RecordingModel(live_model)
        model: AgentModel = recorder
        recorded_at = datetime.now(UTC).strftime("%Y-%m-%d")
        prompts_changed = False
        run = run_info(provider, config, agent_config, live_model, hardware)
    else:
        if recording is None:
            recording = load_recording(recording_file or recording_path(directory, model_name))
        run = recording.run
        agent_config = replay_config(config, run)
        replay = ReplayModel(recording)
        model = replay
        recorded_at = recording.recorded_at
        prompts_changed = recording.prompts_sha256 != prompts_digest()

    client = httpx.AsyncClient(
        transport=httpx.MockTransport(server.handle),
        headers={"User-Agent": user_agent(), "Accept": "application/json"},
        follow_redirects=True,
    )
    with tempfile.TemporaryDirectory(prefix="vulnprio-eval-") as cache_dir:
        cache = JsonCache(Path(cache_dir), 3600)
        async with HttpClient(config.http, client=client) as http:
            results, _ = await research_findings(
                [c.ranked for c in cases],
                model,
                osv=OsvClient(http, cache),
                nvd=NvdClient(http, cache, limiter=RateLimiter(10_000, 1.0)),
                http=http,
                config=agent_config,
            )
    new_recording: ModelRecording | None = None
    if recorder is not None:
        recorder.mark_timeouts(
            [
                finding_key(c.ranked)
                for c, r in zip(cases, results, strict=True)
                if r.cause is FallbackCause.TIMEOUT
            ]
        )
        new_recording = recorder.recording(run)
    steps = new_recording.cases if new_recording is not None else (recording or _empty()).cases
    report = EvalReport(
        model=model.model,
        recorded_at=recorded_at,
        outcomes=tuple(CaseOutcome(c.case, r) for c, r in zip(cases, results, strict=True)),
        min_precision=agent_config.eval_min_precision,
        prompts_changed=prompts_changed,
        mismatches=tuple(replay.mismatches) if replay else (),
        unrecorded=tuple(server.unrecorded),
        run=run,
        metrics={c.case.id: case_metrics(steps.get(finding_key(c.ranked), [])) for c in cases},
    )
    return report, new_recording


def _empty() -> ModelRecording:
    return ModelRecording(model="", recorded_at="", prompts_sha256="", cases={})


def run_info(
    provider: Provider,
    config: Config,
    agent_config: AgentConfig,
    live_model: AgentModel,
    hardware: str | None,
) -> RunInfo:
    """The settings of a live run. Model details come from the Ollama preflight; nothing
    is detected or guessed (hardware is only what the user typed)."""
    run = RunInfo(
        provider=provider,
        finding_timeout_seconds=agent_config.timeout_seconds,
        hardware=printable(hardware.strip(), MAX_HARDWARE_CHARS) if hardware else None,
    )
    if provider is not Provider.OLLAMA:
        return run
    ollama = config.ollama
    info = getattr(live_model, "info", None)
    details = info if isinstance(info, ModelInfo) else None
    return run.model_copy(
        update={
            "ollama_version": details.server_version if details else None,
            "model_digest": details.digest if details else None,
            "quantization": details.quantization if details else None,
            "num_ctx": ollama.num_ctx,
            "think": ollama.think,
            "temperature": ollama.temperature,
            "seed": ollama.seed,
        }
    )


def replay_config(config: Config, run: RunInfo) -> AgentConfig:
    """The [agent] settings a replay uses: those of the recorded provider, with the
    recorded per-finding timeout so that a replayed timeout reads the same."""
    agent_config = agent_config_for(config, run.provider)
    if run.finding_timeout_seconds is None:
        return agent_config
    return agent_config.model_copy(update={"timeout_seconds": run.finding_timeout_seconds})


async def replay_differences(
    directory: Path, config: Config, recording: ModelRecording, live: EvalReport
) -> list[str]:
    """Replay a new recording and list the cases whose outcome differs from the live run
    (empty when the recording reproduces the run exactly)."""
    # The live run already logged each fallback; the replay would repeat every line.
    runner_log = logging.getLogger("vulnprio.agent.runner")
    level = runner_log.level
    runner_log.setLevel(logging.ERROR)
    try:
        replayed, _ = await run_eval(
            directory, config, model_name=recording.model, recording=recording
        )
    finally:
        runner_log.setLevel(level)
    differences = [f"recording mismatch: {m}" for m in replayed.mismatches]
    for ours, theirs in zip(live.outcomes, replayed.outcomes, strict=True):
        if ours.result != theirs.result:
            differences.append(f"{ours.case.id}: the replay gave a different result")
    return differences


# --- Comparing models ------------------------------------------------------------------------


@dataclass(frozen=True)
class Comparison:
    """Every recording replayed offline, one row per model."""

    reports: tuple[EvalReport, ...]
    errors: tuple[str, ...] = ()  # recordings that are invalid or stale, and not compared

    def exit_code(self) -> int:
        """2 when a recording could not be compared; never 1: scores do not fail this."""
        return 2 if self.errors else 0

    def disagreements(self) -> list[tuple[str, str, list[str]]]:
        """(case id, expected, label per model) for each case the models label differently."""
        if len(self.reports) < 2:
            return []
        rows: list[tuple[str, str, list[str]]] = []
        for i, outcome in enumerate(self.reports[0].outcomes):
            labels = [r.outcomes[i].result.assessment.exploit_maturity.value for r in self.reports]
            if len(set(labels)) > 1:
                rows.append((outcome.case.id, outcome.case.expected, labels))
        return rows

    def to_markdown(self) -> str:
        first = self.reports[0] if self.reports else None
        lines = [
            "# Agent model comparison",
            "",
            "Each recording in `recordings/`, replayed offline with "
            "`vulnprio eval-agent --compare`. One run per model. Tokens are the API's own "
            "counts; seconds come from the live run. n/a: the recording does not have it.",
            "",
        ]
        if first is not None:
            n = len(first.outcomes)
            exploited = sum(1 for o in first.outcomes if o.expected_exploit)
            lines += [f"{n} cases: {exploited} exploited, {n - exploited} none.", ""]
        lines += [
            "| Model | Provider | Recorded | Precision | Recall | Rejected assessments "
            "(schema/evidence/consistency) | Invalid tool calls | Fell back to unknown "
            "(timeout/step limit/bad output/rejected twice/other) | Tool calls per finding "
            "(median) | Input tokens | Output tokens | Seconds per finding (median) | Notes |",
            "|---|---|---|---|---|---|---|---|---|---|---|---|---|",
        ]
        for r in self.reports:
            kinds = "/".join(str(v) for v in r.issues_by_kind.values())
            causes = "/".join(str(v) for v in r.fell_back_by_cause.values())
            notes = "prompts changed since this recording" if r.prompts_changed else ""
            cells = (
                r.model,
                r.run.provider.value,
                r.recorded_at,
                _short_ratio(r.precision, r.tp, r.tp + r.fp),
                _short_ratio(r.recall, r.tp, r.tp + r.fn),
                f"{r.rejected_cases} cases ({kinds})",
                _number(r.invalid_tool_calls),
                f"{r.fell_back} ({causes})",
                _number(r.median_tool_calls),
                _number(r.input_tokens),
                _number(r.output_tokens),
                _number(r.median_seconds),
                notes,
            )
            lines.append(_table_row(cells))
        if self.reports:
            names = [name for name, _ in run_details(RunInfo())][1:]
            lines += [
                "",
                "## Runs",
                "",
                "| Model | " + " | ".join(names) + " |",
                "|---|" + "---|" * len(names),
            ]
            for r in self.reports:
                values = [value for _, value in run_details(r.run)][1:]
                lines.append(_table_row((r.model, *values)))
        lines += ["", "## Cases where the models disagree", ""]
        disagreements = self.disagreements()
        if len(self.reports) < 2:
            lines.append("Only one model has a recording.")
        elif not disagreements:
            lines.append("None: every model gave every case the same label.")
        else:
            lines += [
                "| Case | Expected | " + " | ".join(r.model for r in self.reports) + " |",
                "|---|---|" + "---|" * len(self.reports),
            ]
            for case_id, expected, labels in disagreements:
                lines.append(_table_row((case_id, expected, *labels)))
        if self.errors:
            lines += ["", "## Not compared", ""]
            lines += [f"- {printable(e, 500)}" for e in self.errors]
        return "\n".join(lines) + "\n"


def _short_ratio(value: float | None, numerator: int, denominator: int) -> str:
    return "n/a" if value is None else f"{value:.2f} ({numerator}/{denominator})"


async def compare_recordings(directory: Path, config: Config) -> Comparison:
    """Replay every recording in ``directory``/recordings, offline."""
    paths = sorted((directory / "recordings").glob("*.json"))
    if not paths:
        raise EvalError(f"no recordings in {directory / 'recordings'}")
    reports: list[EvalReport] = []
    errors: list[str] = []
    for path in paths:
        try:
            recording = load_recording(path)
        except EvalError as exc:
            errors.append(str(exc))
            continue
        report, _ = await run_eval(
            directory, config, model_name=recording.model, recording=recording
        )
        if report.mismatches:
            errors.append(
                f"{path.name} is stale: {len(report.mismatches)} model calls saw different "
                f"inputs; re-record with: vulnprio eval-agent --live --provider "
                f"{recording.run.provider.value} --model {printable(recording.model, 80)}"
            )
            continue
        reports.append(report)
    return Comparison(reports=tuple(reports), errors=tuple(errors))


def save_recording(recording: ModelRecording, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(recording.model_dump_json(indent=2) + "\n", encoding="utf-8")
