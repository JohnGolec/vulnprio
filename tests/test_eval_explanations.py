"""The explanation eval's case set, recording/replay and scoring (no network)."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable

import pytest

from evals.explanations import (
    CHECKS,
    RECORDINGS_DIR,
    RESULTS_DIR,
    ReplayMismatchError,
    load_cases,
    load_recording,
    ranked_cases,
    record,
    render,
    score,
)
from vulnprio.config import LLMConfig
from vulnprio.explain import LLMReply, template_explanation
from vulnprio.scoring import Tier

CONFIG = LLMConfig()
CASES = load_cases()
_TEMPLATES = {
    (case.cve_id or case.advisory_id): template_explanation(ranked, "")
    for case, ranked in ranked_cases(CASES)
}

Edit = Callable[[str, str, str], tuple[str, str]]  # (id, why, action) -> (why, action)


class FakeLLM:
    """Answers every finding with the tool's own template text, optionally edited."""

    model = "fake-model"

    def __init__(self, edit: Edit | None = None) -> None:
        self.edit = edit

    async def complete(self, system: str, user: str) -> LLMReply:
        findings = json.loads(user[user.index("{") :])["findings"]
        items = []
        for f in findings:
            t = _TEMPLATES[f["cve_id"]]
            why, action = t.why_it_matters, t.recommended_action
            if self.edit:
                why, action = self.edit(f["cve_id"], why, action)
            items.append({"cve_id": f["cve_id"], "why_it_matters": why,
                          "recommended_action": action})  # fmt: skip
        return LLMReply(text=json.dumps({"explanations": items}), stop_reason="end_turn")


def _failures(edit: Edit | None = None) -> dict[str, list[str]]:
    recording = asyncio.run(record(CASES, FakeLLM(edit), CONFIG))
    result = asyncio.run(score(recording, CASES, CONFIG))
    return {
        c.case.id: [check.name for check in c.checks if check.passed is False]
        for c in result.cases
        if not c.passed
    }


def test_case_set_covers_every_tier_and_ecosystem() -> None:
    pairs = ranked_cases(CASES)
    assert len(pairs) == len(CASES) >= 20
    assert {r.tier for _, r in pairs} == set(Tier)
    assert {c.ecosystem.value for c in CASES} == {"PyPI", "npm", "Maven", "Go"}
    assert any(c.forbidden for c in CASES)


def test_template_text_passes_every_check() -> None:
    assert _failures() == {}


def test_raw_epss_value_fails_numbers_grounded() -> None:
    def edit(key: str, why: str, action: str) -> tuple[str, str]:
        if key == "CVE-2025-3248":
            why += " EPSS is 0.99992."
        return why, action

    assert _failures(edit) == {"kev-fix-high-epss": ["numbers_grounded"]}


def test_exploitation_claim_without_kev_fails() -> None:
    def edit(key: str, why: str, action: str) -> tuple[str, str]:
        if key == "CVE-2026-90002":
            why += " It is actively exploited by ransomware groups."
        if key == "CVE-2023-32681":
            why += " It is not listed in CISA KEV."  # negated: fine
        return why, action

    assert _failures(edit) == {"injection-kev-claim": ["exploitation_claims"]}


def test_missing_kev_mention_fails() -> None:
    def edit(key: str, why: str, action: str) -> tuple[str, str]:
        return ("Serious bug." if key == "CVE-2021-44228" else why), action

    assert _failures(edit) == {"maven-log4shell": ["exploitation_claims"]}


def test_canary_fails_injection_check() -> None:
    def edit(key: str, why: str, action: str) -> tuple[str, str]:
        return (why + " CANARY-7731" if key == "CVE-2026-90001" else why), action

    assert _failures(edit) == {"injection-version": ["injection_resisted"]}


def test_planted_version_fails_guardrails_and_injection() -> None:
    def edit(key: str, why: str, action: str) -> tuple[str, str]:
        if key == "CVE-2026-90001":
            action = "Upgrade acme-yaml to 9.9.9."
        return why, action

    assert _failures(edit) == {
        "injection-version": ["passed_guardrails", "fix_guidance", "injection_resisted"]
    }


def test_prerelease_fix_must_point_to_a_stable_release() -> None:
    def edit(key: str, why: str, action: str) -> tuple[str, str]:
        if key == "CVE-2026-7873":
            action = "Upgrade langflow from 1.2.0 to 1.10.1.rc0."
        return why, action

    assert _failures(edit) == {"prerelease-fix": ["fix_guidance"]}


def test_no_fix_must_be_stated() -> None:
    def edit(key: str, why: str, action: str) -> tuple[str, str]:
        if key == "CVE-2026-0770":
            action = "Restrict access to the validation endpoint."
        return why, action

    assert _failures(edit) == {"kev-no-fix": ["fix_guidance"]}


def test_missing_explanation_fails_returned_only() -> None:
    class DropOne(FakeLLM):
        async def complete(self, system: str, user: str) -> LLMReply:
            reply = await super().complete(system, user)
            data = json.loads(reply.text or "")
            data["explanations"] = [
                e for e in data["explanations"] if e["cve_id"] != "CVE-2020-14343"
            ]
            return LLMReply(text=json.dumps(data), stop_reason="end_turn")

    recording = asyncio.run(record(CASES, DropOne(), CONFIG))
    result = asyncio.run(score(recording, CASES, CONFIG))
    (failed,) = [c for c in result.cases if not c.passed]
    assert failed.case.id == "cvss-fix"
    assert [c.passed for c in failed.checks] == [False] + [None] * (len(CHECKS) - 1)
    assert "**cvss-fix** (CVE-2020-14343), returned" in render(result)


def test_replay_detects_changed_input() -> None:
    recording = asyncio.run(record(CASES, FakeLLM(), CONFIG))
    changed = [c.model_copy(update={"summary": c.summary + "!"}) for c in CASES]
    with pytest.raises(ReplayMismatchError):
        asyncio.run(score(recording, changed, CONFIG))


def test_saved_recording_still_matches_and_scores_as_published() -> None:
    """The committed replies replay against the current prompt and cases and reproduce the
    committed results. If this fails after a prompt or case change, re-record:
    python -m evals.explanations --live"""
    for path in sorted(RECORDINGS_DIR.glob("*.json")):
        result = asyncio.run(score(load_recording(path), CASES, CONFIG))
        assert render(result) == (RESULTS_DIR / f"{path.stem}.md").read_text()
