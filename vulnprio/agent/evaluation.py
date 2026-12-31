"""Evaluate the research agent on fixed cases with known exploit status, offline.

    vulnprio eval-agent            # replay recorded model replies (offline; used in CI)
    vulnprio eval-agent --live     # call the model, save its replies, then score them

Each case in evals/agent/cases.json is a real CVE in a real package, labelled "exploited"
(listed in CISA KEV) or "none" (recent, low EPSS, no known exploit when recorded).
scripts/record_agent_fixtures.py records what the tools would see for each case (the OSV
record, the NVD references, the KEV entry, EPSS and the allowlisted reference pages) into
evals/agent/fixtures/. The eval serves those recordings through an httpx MockTransport, so
the real tools, allowlist, redirect checks and validation all run, but nothing touches the
network. Even --live calls only the model.

Model replies are recorded per case together with a hash of what the model was shown. A
replay whose inputs no longer match the recording (the tools or fixtures changed) is an
error: re-record with --live.

Scores: precision and recall for "exploit found" (weaponized or poc_public), and how
often an assessment was rejected by the schema, evidence or consistency checks. The run
fails when precision falls below [agent] eval_min_precision.
"""

from __future__ import annotations

import hashlib
import json
import logging
import tempfile
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from vulnprio.config import Config, Provider, agent_config_for
from vulnprio.models import Component, DataState, Ecosystem, EnrichedFinding, EpssScore, KevEntry
from vulnprio.parsers.common import normalize_pypi_name
from vulnprio.scoring import RankedFinding, rank_findings
from vulnprio.sources.cache import JsonCache
from vulnprio.sources.cvss import best_score
from vulnprio.sources.http import HttpClient, user_agent
from vulnprio.sources.nvd import NvdClient
from vulnprio.sources.osv import OsvClient, OsvRecord, build_matches
from vulnprio.sources.ratelimit import RateLimiter

from .models import AgentResult, AgentSource, ExploitMaturity, IssueKind
from .prompts import ASSESS_SYSTEM, ASSESSMENT_TOOL, PLAN_SYSTEM, tool_schemas
from .protocol import AgentModel, AgentModelError, AgentView, Finish, PlanDecision, ToolRequest
from .runner import research_findings

log = logging.getLogger(__name__)

DEFAULT_DIR = Path("evals/agent")
EXPLOIT_LABELS = frozenset({ExploitMaturity.WEAPONIZED, ExploitMaturity.POC_PUBLIC})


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


class RecordedStep(_Model):
    kind: Literal["plan", "assess"]
    view_sha256: str
    reply: dict[str, Any]


class ModelRecording(_Model):
    model: str
    recorded_at: str
    prompts_sha256: str
    cases: dict[str, list[RecordedStep]]

    def errors(self) -> list[str]:
        """Model calls that failed while recording, as "CVE: message"."""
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
    """Wraps the live model and records every reply, per case."""

    def __init__(self, inner: AgentModel) -> None:
        self.inner = inner
        self.model = inner.model
        self.steps: dict[str, list[RecordedStep]] = {}

    def _add(self, view: AgentView, kind: Literal["plan", "assess"], reply: dict[str, Any]) -> None:
        step = RecordedStep(kind=kind, view_sha256=view_digest(view), reply=reply)
        self.steps.setdefault(str(view.finding["cve_id"]), []).append(step)

    async def plan(self, view: AgentView) -> PlanDecision:
        try:
            decision = await self.inner.plan(view)
        except AgentModelError as exc:
            self._add(view, "plan", {"error": str(exc)})
            raise
        if isinstance(decision, Finish):
            self._add(view, "plan", {"finish": True})
        else:
            reply = {"call_id": decision.call_id, "tool": decision.name, "args": decision.args}
            self._add(view, "plan", reply)
        return decision

    async def assess(self, view: AgentView) -> str:
        try:
            raw = await self.inner.assess(view)
        except AgentModelError as exc:
            self._add(view, "assess", {"error": str(exc)})
            raise
        self._add(view, "assess", {"raw": raw})
        return raw

    def recording(self) -> ModelRecording:
        return ModelRecording(
            model=self.model,
            recorded_at=datetime.now(UTC).strftime("%Y-%m-%d"),
            prompts_sha256=prompts_digest(),
            cases=self.steps,
        )


class ReplayModel:
    """Returns recorded replies in order; any difference from the recording is noted."""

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
        if step.kind != kind or step.view_sha256 != view_digest(view):
            self.mismatches.append(f"{cve}: {kind} call {index + 1} saw different inputs")
            raise AgentModelError("recording does not match")
        if "error" in step.reply:
            raise AgentModelError(str(step.reply["error"]))
        return step.reply

    async def plan(self, view: AgentView) -> PlanDecision:
        reply = self._step(view, "plan")
        if reply.get("finish"):
            return Finish()
        return ToolRequest(
            call_id=str(reply["call_id"]), name=str(reply["tool"]), args=dict(reply["args"])
        )

    async def assess(self, view: AgentView) -> str:
        return str(self._step(view, "assess")["raw"])


def recording_path(directory: Path, model: str) -> Path:
    safe = "".join(ch if ch.isalnum() or ch in "-._" else "_" for ch in model)
    return directory / "recordings" / f"{safe}.json"


def results_path(directory: Path, model: str) -> Path:
    return directory / "results" / recording_path(directory, model).with_suffix(".md").name


def load_recording(path: Path) -> ModelRecording:
    try:
        return ModelRecording.model_validate_json(path.read_text())
    except OSError:
        raise EvalError(
            f"no recording at {path}; record one with: vulnprio eval-agent --live"
        ) from None
    except ValidationError as exc:
        raise EvalError(f"invalid recording {path}: {exc}") from None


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
            "| Case | Expected | Got | Confidence | Result | Notes |",
            "|---|---|---|---|---|---|",
        ]
        for row in self.case_rows():
            lines.append("| " + " | ".join(c.replace("|", "\\|") for c in row) + " |")
        return "\n".join(lines) + "\n"


def _ratio(value: float | None, numerator: int, denominator: int) -> str:
    return (
        "n/a (no exploit predictions)"
        if value is None
        else f"{value:.2f} ({numerator}/{denominator})"
    )


def _percent(part: int, whole: int) -> str:
    return f"{100 * part / whole:.0f}%" if whole else "0%"


# --- Running ---------------------------------------------------------------------------------


async def run_eval(
    directory: Path,
    config: Config,
    *,
    model_name: str,
    provider: Provider = Provider.ANTHROPIC,
    live_model: AgentModel | None = None,
    recording_file: Path | None = None,
) -> tuple[EvalReport, ModelRecording | None]:
    """Run every case. With ``live_model`` the replies are recorded and returned; otherwise
    they are replayed from ``recording_file`` (default: recordings/<model>.json). The
    provider picks the timeout and concurrency (config.agent_config_for)."""
    cases = load_cases(directory)
    agent_config = agent_config_for(config, provider)
    server = ReplayServer.from_cases(cases)
    recorder: RecordingModel | None = None
    replay: ReplayModel | None = None
    if live_model is not None:
        recorder = RecordingModel(live_model)
        model: AgentModel = recorder
        recorded_at = datetime.now(UTC).strftime("%Y-%m-%d")
        prompts_changed = False
    else:
        recording = load_recording(recording_file or recording_path(directory, model_name))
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
    report = EvalReport(
        model=model.model,
        recorded_at=recorded_at,
        outcomes=tuple(CaseOutcome(c.case, r) for c, r in zip(cases, results, strict=True)),
        min_precision=agent_config.eval_min_precision,
        prompts_changed=prompts_changed,
        mismatches=tuple(replay.mismatches) if replay else (),
        unrecorded=tuple(server.unrecorded),
    )
    return report, recorder.recording() if recorder else None


def save_recording(recording: ModelRecording, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(recording.model_dump_json(indent=2) + "\n", encoding="utf-8")
