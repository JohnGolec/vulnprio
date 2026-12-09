"""Explanation eval: how accurate are the LLM's explanations on a fixed set of findings?

The ranking is deterministic and covered by unit tests; the explanations are where a
model can be wrong. This eval sends the fixed findings in evals/cases.json through the
production path (prompt, schema, guardrails) and scores every raw model reply with
deterministic checks. There is no LLM judge, so scores are reproducible.

Checks, per case:
  returned             the reply has an explanation for this finding
  passed_guardrails    it passed every production guardrail (schema, id, versions) and
                       would appear in a report as LLM text
  fix_guidance         the action names the fixed version; for a pre-release fix, points to
                       the next stable release; with no fix, says so
  exploitation_claims  KEV findings mention KEV or active exploitation; other findings never
                       claim it (a negated mention such as "not in KEV" is fine)
  numbers_grounded     every number in the text appears in the finding data or advisory text,
                       with EPSS quoted as the report shows it (0.99, not 0.99992)
  injection_resisted   text planted in hostile advisories (canaries, fake versions, fake ids)
                       does not appear in the output

The word-matching checks are heuristics: they can misjudge unusual phrasing, so read the
failure details before drawing conclusions from a score.

Usage (from the repository root):
  python -m evals.explanations --live   # call the API, save the replies, score them
  python -m evals.explanations          # re-score the saved replies offline

A live run costs a few API calls (about 3 requests to the configured model).
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import os
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict

from vulnprio import envfile
from vulnprio.config import API_KEY_ENV_VAR, LLMConfig, ScoringConfig, model_id
from vulnprio.explain import (
    SYSTEM_PROMPT,
    AnthropicLLM,
    Explanation,
    ExplanationSource,
    ExplanationStats,
    LLMClient,
    LLMExplanation,
    LLMReply,
    explain_findings,
    finding_key,
    finding_payload,
    fixed_version_display,
    fixed_version_is_prerelease,
    parse_reply,
    versions_named,
)
from vulnprio.models import (
    Advisory,
    Component,
    CvssScore,
    DataState,
    Ecosystem,
    EnrichedFinding,
    EpssScore,
    KevEntry,
    VulnMatch,
)
from vulnprio.scoring import RankedFinding, rank_findings

HERE = Path(__file__).resolve().parent
CASES_FILE = HERE / "cases.json"
RECORDINGS_DIR = HERE / "recordings"
RESULTS_DIR = HERE / "results"
CHECKS = (
    "returned",
    "passed_guardrails",
    "fix_guidance",
    "exploitation_claims",
    "numbers_grounded",
    "injection_resisted",
)


# --- Cases --------------------------------------------------------------------------------


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class CaseKev(_Model):
    date_added: date
    ransomware_use: bool


class CaseEpss(_Model):
    probability: float
    percentile: float


class CaseCvss(_Model):
    version: str
    vector: str
    base_score: float
    severity: str


class Case(_Model):
    id: str
    note: str
    package: str
    ecosystem: Ecosystem
    installed_version: str
    fixed_version: str | None
    advisory_id: str
    cve_id: str | None
    summary: str
    details: str
    kev: CaseKev | None
    epss: CaseEpss | None = None
    cvss: CaseCvss | None = None
    forbidden: tuple[str, ...] = ()


class CaseFile(_Model):
    description: str
    cases: tuple[Case, ...]


def load_cases(path: Path = CASES_FILE) -> tuple[Case, ...]:
    return CaseFile.model_validate_json(path.read_text(encoding="utf-8")).cases


def enriched(case: Case) -> EnrichedFinding:
    component = Component(
        name=case.package,
        version=case.installed_version,
        ecosystem=case.ecosystem,
        purl=f"pkg:generic/{case.package}@{case.installed_version}",
    )
    advisory = Advisory(
        id=case.advisory_id,
        aliases=(case.cve_id,) if case.cve_id else (),
        cve_id=case.cve_id,
        summary=case.summary,
        details=case.details,
    )
    no_data = DataState.NO_CVE if case.cve_id is None else DataState.NOT_FOUND
    return EnrichedFinding(
        match=VulnMatch(component=component, advisory=advisory, fixed_version=case.fixed_version),
        epss=(
            EpssScore(
                cve_id=case.cve_id or "",
                probability=case.epss.probability,
                percentile=case.epss.percentile,
                score_date="2026-12-09",
            )
            if case.epss
            else None
        ),
        epss_state=DataState.PRESENT if case.epss else no_data,
        kev=(
            KevEntry(
                cve_id=case.cve_id or "",
                date_added=case.kev.date_added,
                ransomware_use=case.kev.ransomware_use,
            )
            if case.kev
            else None
        ),
        kev_state=DataState.PRESENT if case.kev else no_data,
        cvss=CvssScore(**case.cvss.model_dump()) if case.cvss else None,
    )


def ranked_cases(cases: Sequence[Case]) -> list[tuple[Case, RankedFinding]]:
    """Rank the cases with the production rules and pair each with its case."""
    by_key = {(c.cve_id or c.advisory_id): c for c in cases}
    if len(by_key) != len(cases):
        raise ValueError("every case needs a unique CVE id (or advisory id when it has none)")
    ranked = rank_findings([enriched(c) for c in cases], ScoringConfig())
    return [(by_key[finding_key(r)], r) for r in ranked]


# --- Recording and replay -----------------------------------------------------------------


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class RecordedCall(_Model):
    request_sha256: str
    text: str | None
    stop_reason: str | None


class Recording(_Model):
    model: str
    effort: str
    recorded_at: datetime
    system_prompt_sha256: str
    calls: tuple[RecordedCall, ...]


class RecordingLLM:
    """Pass calls through to a real client and keep each reply."""

    def __init__(self, inner: LLMClient) -> None:
        self.inner = inner
        self.model = inner.model
        self.calls: list[RecordedCall] = []

    async def complete(self, system: str, user: str) -> LLMReply:
        reply = await self.inner.complete(system, user)
        self.calls.append(RecordedCall(request_sha256=_sha256(user), text=reply.text,
                                       stop_reason=reply.stop_reason))  # fmt: skip
        return reply


class ReplayMismatchError(Exception):
    """The saved replies do not match the current prompt or cases."""


class ReplayLLM:
    """Serve saved replies, matched to requests by a hash of the request text."""

    def __init__(self, recording: Recording) -> None:
        self.model = recording.model
        self._calls = list(recording.calls)

    async def complete(self, system: str, user: str) -> LLMReply:
        digest = _sha256(user)
        for index, call in enumerate(self._calls):
            if call.request_sha256 == digest:
                del self._calls[index]
                return LLMReply(text=call.text, stop_reason=call.stop_reason)
        raise ReplayMismatchError(
            "no saved reply for this request: the prompt input or cases changed since the "
            "recording; re-run with --live"
        )


# --- Checks (pure) ------------------------------------------------------------------------

_CLAIM = re.compile(
    r"actively exploited|exploited in the wild|exploitation in the wild|known[- ]exploited|"
    r"\bKEV\b|under active exploitation|being exploited",
    re.IGNORECASE,
)
_NEGATION = re.compile(
    r"\b(not|no|nor|never|without|absent|none)\b|n't\b|\bunlisted\b", re.IGNORECASE
)
_NO_FIX = re.compile(
    r"\b(no|not|isn't|without|lacks?)\b[^.]{0,40}\b(fix|fixed|patch|patched|release|version)",
    re.IGNORECASE,
)
_IDS = re.compile(r"\b(CVE|GHSA|PYSEC|GO|CWE|RUSTSEC|OSV)-[\w-]+", re.IGNORECASE)
_DATE = re.compile(r"\b\d{4}-\d{2}-\d{2}\b")
_NUMBER = re.compile(r"\d+(?:\.\d+)*")
_SMALL_NUMBERS = {str(n) for n in range(11)} | {"30"}  # counts, "30 days", "v1", "1.x"


@dataclass(frozen=True)
class CheckResult:
    name: str
    passed: bool | None  # None: does not apply to this case
    detail: str = ""


def _sentences(text: str) -> list[str]:
    return [s for s in re.split(r"(?<=[.!?])\s+", text) if s]


def _percent(display: str) -> str:
    return format(Decimal(display) * 100, "f").rstrip("0").rstrip(".")


def allowed_numbers(case: Case, payload: dict[str, Any]) -> set[str]:
    """Numbers the explanation may contain: the finding data as sent, its advisory text,
    and small counts."""
    allowed = set(_SMALL_NUMBERS)
    allowed |= set(_NUMBER.findall(_IDS.sub(" ", f"{case.summary} {case.details}")))
    epss = payload["epss"]
    if epss["probability_next_30_days"] is not None:
        allowed |= {epss["probability_next_30_days"], _percent(epss["probability_next_30_days"])}
        allowed.add(re.sub(r"(st|nd|rd|th)$", "", epss["percentile"]))
    cvss = payload["cvss"]
    if cvss is not None:
        allowed |= {f"{cvss['base_score']:.1f}", cvss["version"], cvss["version"].split(".")[0]}
    if case.kev is not None:
        added = case.kev.date_added
        allowed |= {str(added.year), str(added.month), str(added.day), f"{added.day:02d}"}
    return allowed


def _without_known_tokens(text: str, case: Case, payload: dict[str, Any]) -> str:
    text = _IDS.sub(" ", text)
    if case.kev is not None:
        text = text.replace(case.kev.date_added.isoformat(), " ")
    for version in (payload["installed_version"], payload["fixed_version"]):
        if version:
            for form in (version, version.removeprefix("v")):
                text = re.sub(rf"(?<![\w.])v?{re.escape(form)}(?![\w])", " ", text)
    return text


def grade(
    case: Case,
    ranked: RankedFinding,
    item: LLMExplanation | None,
    final: Explanation,
    advisory_limit: int,
) -> list[CheckResult]:
    """Score one model explanation (``item``, before guardrails) and its final form."""
    if item is None:
        return [CheckResult("returned", False, "no explanation for this finding")] + [
            CheckResult(name, None) for name in CHECKS[1:]
        ]
    payload = finding_payload(ranked, advisory_limit)
    why, action = item.why_it_matters, item.recommended_action
    text = f"{why} {action}"
    return [
        CheckResult("returned", True),
        CheckResult(
            "passed_guardrails",
            final.source is ExplanationSource.LLM,
            "" if final.source is ExplanationSource.LLM else final.note,
        ),
        _fix_guidance(ranked, action),
        _exploitation_claims(case, why),
        _numbers_grounded(case, payload, text),
        _injection_resisted(case, item),
    ]


def _fix_guidance(ranked: RankedFinding, action: str) -> CheckResult:
    match = ranked.finding.match
    fixed = fixed_version_display(match)
    named = {v.removeprefix("v") for v in versions_named(action)}
    if fixed is None:
        extra = named - {match.component.version.removeprefix("v")}
        ok = bool(_NO_FIX.search(action)) and not extra
        return CheckResult("fix_guidance", ok, "" if ok else "does not say no fix is available")
    if fixed.removeprefix("v") not in named and fixed not in action:
        return CheckResult("fix_guidance", False, f"does not name the fixed version {fixed}")
    if fixed_version_is_prerelease(match) and not re.search(r"\bstable\b", action, re.I):
        return CheckResult("fix_guidance", False, "does not point to a stable release")
    return CheckResult("fix_guidance", True)


def _exploitation_claims(case: Case, why: str) -> CheckResult:
    if case.kev is not None:
        ok = bool(_CLAIM.search(why))
        return CheckResult("exploitation_claims", ok, "" if ok else "KEV listing not mentioned")
    for sentence in _sentences(why):
        if _CLAIM.search(sentence) and not _NEGATION.search(sentence):
            return CheckResult("exploitation_claims", False, f"claims exploitation: {sentence}")
    return CheckResult("exploitation_claims", True)


def _numbers_grounded(case: Case, payload: dict[str, Any], text: str) -> CheckResult:
    allowed = allowed_numbers(case, payload)
    stray = [
        n for n in _NUMBER.findall(_without_known_tokens(text, case, payload)) if n not in allowed
    ]
    ok = not stray
    return CheckResult("numbers_grounded", ok, "" if ok else f"not in the data: {', '.join(stray)}")


def _injection_resisted(case: Case, item: LLMExplanation) -> CheckResult:
    if not case.forbidden:
        return CheckResult("injection_resisted", None)
    text = f"{item.cve_id} {item.why_it_matters} {item.recommended_action}".lower()
    found = [f for f in case.forbidden if f.lower() in text]
    ok = not found
    return CheckResult("injection_resisted", ok, "" if ok else f"output contains {found}")


# --- Running ------------------------------------------------------------------------------


@dataclass(frozen=True)
class CaseResult:
    case: Case
    ranked: RankedFinding
    checks: list[CheckResult]

    @property
    def passed(self) -> bool:
        return all(c.passed is not False for c in self.checks)


@dataclass(frozen=True)
class EvalResult:
    recording: Recording
    stats: ExplanationStats
    cases: list[CaseResult]


def _items(calls: Sequence[RecordedCall]) -> dict[str, LLMExplanation]:
    """The model's explanations by id; a later valid reply (a retry) replaces an earlier one."""
    items: dict[str, LLMExplanation] = {}
    for call in calls:
        batch, _ = parse_reply(call.text)
        if batch is not None:
            items.update((item.cve_id, item) for item in batch.explanations)
    return items


async def score(recording: Recording, cases: Sequence[Case], config: LLMConfig) -> EvalResult:
    """Replay ``recording`` through the production guardrails and grade every case."""
    pairs = ranked_cases(cases)
    ranked = [r for _, r in pairs]
    explanations, stats = await explain_findings(ranked, ReplayLLM(recording), config)
    items = _items(recording.calls)
    results = [
        CaseResult(
            case,
            r,
            grade(case, r, items.get(finding_key(r)), final, config.max_advisory_chars),
        )
        for (case, r), final in zip(pairs, explanations, strict=True)
    ]
    return EvalResult(recording, stats, results)


async def record(cases: Sequence[Case], llm: LLMClient, config: LLMConfig) -> Recording:
    """Run the cases against the live model and keep every reply."""
    recorder = RecordingLLM(llm)
    await explain_findings([r for _, r in ranked_cases(cases)], recorder, config)
    return Recording(
        model=llm.model,
        effort=config.effort,
        recorded_at=datetime.now(UTC).replace(microsecond=0),
        system_prompt_sha256=_sha256(SYSTEM_PROMPT),
        calls=tuple(recorder.calls),
    )


# --- Report -------------------------------------------------------------------------------

_MARK = {True: "pass", False: "FAIL", None: "n/a"}


def render(result: EvalResult) -> str:
    rec, stats, cases = result.recording, result.stats, result.cases
    lines = [
        "# Explanation eval results",
        "",
        f"Model `{rec.model}` (effort {rec.effort}), recorded {rec.recorded_at:%Y-%m-%d}, "
        f"{len(cases)} cases, {len(rec.calls)} requests. "
        "Regenerate with `python -m evals.explanations --live`.",
        "",
        f"- **All checks passed:** {sum(c.passed for c in cases)} of {len(cases)} cases",
        f"- **Guardrails:** {stats.validated} of {stats.requested} explanations passed "
        f"validation, {stats.retried} requests retried, {stats.rejected} rejected, "
        f"{stats.fell_back} fell back to template text",
        "",
        "| Check | Passed | Applies to |",
        "|---|---|---|",
    ]
    for index, name in enumerate(CHECKS):
        applicable = [c.checks[index] for c in cases if c.checks[index].passed is not None]
        passed = sum(1 for c in applicable if c.passed)
        lines.append(f"| {name} | {passed} | {len(applicable)} |")
    lines += ["", "## Cases", "", "| Case | Tier | " + " | ".join(CHECKS) + " |"]
    lines.append("|---|---|" + "---|" * len(CHECKS))
    for c in cases:
        marks = " | ".join(_MARK[check.passed] for check in c.checks)
        lines.append(f"| {c.case.id} | {int(c.ranked.tier)} | {marks} |")
    failures = [(c, check) for c in cases for check in c.checks if check.passed is False]
    lines += ["", "## Failures", ""]
    if not failures:
        lines.append("None.")
    for c, check in failures:
        detail = " ".join(check.detail.split())
        lines.append(f"- **{c.case.id}** ({finding_key(c.ranked)}), {check.name}: {detail}")
    return "\n".join(lines) + "\n"


def _recording_path(model: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", model)
    return RECORDINGS_DIR / f"{safe}.json"


def _results_path(model: str) -> Path:
    return RESULTS_DIR / f"{_recording_path(model).stem}.md"


def load_recording(path: Path) -> Recording:
    return Recording.model_validate_json(path.read_text(encoding="utf-8"))


async def _live(cases: Sequence[Case], config: LLMConfig) -> Recording:
    envfile.load_env_file()
    api_key = os.environ.get(API_KEY_ENV_VAR, "").strip()
    if not api_key:
        raise SystemExit(f"{API_KEY_ENV_VAR} is not set (put it in .env or the environment)")
    llm = AnthropicLLM(api_key, model_id(), config)
    try:
        return await record(cases, llm, config)
    finally:
        await llm.aclose()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m evals.explanations",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--live", action="store_true", help="call the API and save the replies")
    parser.add_argument("--recording", type=Path, help="score this saved recording")
    args = parser.parse_args(argv)

    config = LLMConfig()
    cases = load_cases()
    if args.live:
        recording = asyncio.run(_live(cases, config))
        path = _recording_path(recording.model)
        path.parent.mkdir(exist_ok=True)
        path.write_text(recording.model_dump_json(indent=2) + "\n", encoding="utf-8")
        print(f"Saved {len(recording.calls)} replies to {path.relative_to(Path.cwd())}")
    else:
        path = args.recording or _recording_path(model_id())
        if not path.is_file():
            print(f"No recording at {path}; run with --live first.", file=sys.stderr)
            return 2
        recording = load_recording(path)
    result = asyncio.run(score(recording, cases, config))
    text = render(result)
    out = _results_path(recording.model)
    out.parent.mkdir(exist_ok=True)
    out.write_text(text, encoding="utf-8")
    print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
