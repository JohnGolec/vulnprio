"""Guardrails 4 and 5: evidence must be fetched in this run, and labels must be consistent."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.agent_helpers import LOG4SHELL_CVE, log4shell
from tests.test_agent_graph import KEV, NVD, ScriptedModel, assessment, research_then_finish, run
from tests.test_scoring import finding, rank_one
from vulnprio.agent.models import AgentSource, ExploitMaturity, IssueKind, ValidationIssue
from vulnprio.agent.protocol import AgentView, Finish, PlanDecision, ToolRequest
from vulnprio.agent.tools import KEV_CATALOG_URL, RunLedger, ToolCall
from vulnprio.agent.validate import validate_assessment
from vulnprio.models import DataState, EnrichedFinding

NVD_PAGE = f"https://nvd.nist.gov/vuln/detail/{LOG4SHELL_CVE}"
OSV_PAGE = "https://osv.dev/vulnerability/GHSA-jfh8-c2jp-5v3q"
EXPLOIT_DB = "https://www.exploit-db.com/exploits/50592"
GITHUB_POC = "https://github.com/nu11secur1ty/CVE-mitre/tree/main/CVE-2021-44228"
GITHUB_NOTES = "https://github.com/apache/logging-log4j2/pull/608"
NOT_IN_KEV = log4shell(kev_state=DataState.NOT_FOUND)


def ledger(
    *,
    fetched: dict[str, set[str]] | None = None,
    listed: dict[str, set[str]] | None = None,
    ok: tuple[str, ...] = (),
) -> RunLedger:
    result = RunLedger()
    for url, labels in (listed or {}).items():
        for label in labels:
            result.add_reference(url, label)
    for url, labels in (fetched or {}).items():
        result.mark_fetched(url, labels)
    result.calls.extend(ToolCall(tool=t, url=None, status="ok") for t in ok)
    return result


def check(
    maturity: str,
    evidence: list[str],
    run_ledger: RunLedger,
    target: EnrichedFinding | None = None,
) -> ValidationIssue | None:
    raw = assessment(
        maturity=maturity,
        evidence=[{"url": u, "summary": "What the page shows."} for u in evidence],
    )
    _, issue = validate_assessment(raw, LOG4SHELL_CVE, target or log4shell(), run_ledger)
    return issue


# --- Guardrail 4: schema and evidence ---------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (None, "empty response"),
        ("{nope", "invalid JSON"),
        (json.dumps({"cve_id": LOG4SHELL_CVE}), "JSON does not match the schema"),
        (assessment(confidence="certain"), "JSON does not match the schema"),
        (
            json.dumps({**json.loads(assessment()), "tier": 4}),  # no extra fields
            "JSON does not match the schema",
        ),
        (assessment(key="CVE-1999-0001"), "cve_id CVE-1999-0001 does not match the finding"),
    ],
)
def test_schema_problems(raw: str | None, message: str) -> None:
    result, issue = validate_assessment(raw, LOG4SHELL_CVE, log4shell(), RunLedger())
    assert result is None
    assert issue == ValidationIssue(kind=IssueKind.SCHEMA, message=message)


def test_evidence_must_have_been_fetched() -> None:
    listed_only = ledger(listed={GITHUB_POC: {"NVD:Exploit"}}, fetched={KEV_CATALOG_URL: {"KEV"}})
    issue = check("weaponized", [KEV_CATALOG_URL, GITHUB_POC], listed_only)
    assert issue is not None
    assert issue.kind is IssueKind.EVIDENCE
    assert issue.message == f"evidence URL {GITHUB_POC} was not fetched in this run"


def test_invented_evidence_url_is_rejected() -> None:
    issue = check(
        "weaponized", ["https://example.com/made-up"], ledger(fetched={KEV_CATALOG_URL: {"KEV"}})
    )
    assert issue is not None
    assert issue.kind is IssueKind.EVIDENCE


def test_url_spelling_differences_still_match() -> None:
    fetched = ledger(fetched={KEV_CATALOG_URL: {"KEV"}})
    upper = KEV_CATALOG_URL.replace("https://www.cisa.gov", "HTTPS://WWW.CISA.GOV")
    assert check("weaponized", [upper], fetched) is None


def test_valid_assessment_is_cleaned() -> None:
    raw = assessment(
        evidence=[
            {"url": KEV_CATALOG_URL, "summary": "  Listed\n in KEV\x07  since 2021. "},
            {"url": KEV_CATALOG_URL, "summary": "duplicate"},
        ]
    )
    result, issue = validate_assessment(
        raw, LOG4SHELL_CVE, log4shell(), ledger(fetched={KEV_CATALOG_URL: {"KEV"}})
    )
    assert issue is None
    assert result is not None
    assert [(e.url, e.summary) for e in result.evidence] == [
        (KEV_CATALOG_URL, "Listed in KEV? since 2021.")
    ]


# --- Guardrail 5: consistency -------------------------------------------------------------------


def test_weaponized_via_kev_listing() -> None:
    assert (
        check("weaponized", [KEV_CATALOG_URL], ledger(fetched={KEV_CATALOG_URL: {"KEV"}})) is None
    )


@pytest.mark.parametrize(
    ("url", "labels"),
    [(EXPLOIT_DB, set()), (GITHUB_POC, {"NVD:Exploit"}), (GITHUB_NOTES, {"OSV:EVIDENCE"})],
)
def test_weaponized_via_a_fetched_exploit_url(url: str, labels: set[str]) -> None:
    assert check("weaponized", [url], ledger(fetched={url: labels}), NOT_IN_KEV) is None


def test_weaponized_without_kev_or_exploit_url_is_rejected() -> None:
    fetched = ledger(fetched={NVD_PAGE: set(), GITHUB_NOTES: {"OSV:WEB"}})
    issue = check("weaponized", [NVD_PAGE, GITHUB_NOTES], fetched, NOT_IN_KEV)
    assert issue == ValidationIssue(
        kind=IssueKind.CONSISTENCY,
        message="weaponized requires a KEV listing or an exploit URL in the evidence",
    )


def test_weaponized_when_kev_was_unavailable_needs_an_exploit_url() -> None:
    unavailable = log4shell(kev_state=DataState.UNAVAILABLE)
    issue = check("weaponized", [NVD_PAGE], ledger(fetched={NVD_PAGE: set()}), unavailable)
    assert issue is not None
    assert "requires a KEV listing" in issue.message


@pytest.mark.parametrize("maturity", ["weaponized", "poc_public"])
def test_exploit_claims_must_cite_evidence(maturity: str) -> None:
    issue = check(maturity, [], ledger(fetched={KEV_CATALOG_URL: {"KEV"}}))
    assert issue is not None
    assert issue.message == f"{maturity} must cite at least one evidence URL"


def test_poc_public_with_an_nvd_exploit_tag_citing_the_nvd_record() -> None:
    seen = ledger(listed={GITHUB_POC: {"NVD:Exploit"}}, fetched={NVD_PAGE: set()})
    assert check("poc_public", [NVD_PAGE], seen, NOT_IN_KEV) is None


def test_poc_public_without_an_exploit_signal_is_rejected() -> None:
    seen = ledger(listed={GITHUB_NOTES: {"NVD:Patch"}}, fetched={NVD_PAGE: set()})
    issue = check("poc_public", [NVD_PAGE], seen, NOT_IN_KEV)
    assert issue is not None
    assert issue.kind is IssueKind.CONSISTENCY
    assert issue.message.startswith("poc_public requires an exploit reference seen in this run")


def test_none_found_is_rejected_for_kev_listed_findings() -> None:
    researched = ledger(fetched={NVD_PAGE: set()}, ok=("check_kev", "fetch_nvd"))
    issue = check("none_found", [], researched, log4shell())
    assert issue == ValidationIssue(
        kind=IssueKind.CONSISTENCY,
        message="none_found is not allowed for a finding listed in KEV",
    )


def test_none_found_contradicting_exploit_references_is_rejected() -> None:
    seen = ledger(listed={GITHUB_POC: {"NVD:Exploit"}}, ok=("check_kev", "fetch_nvd"))
    issue = check("none_found", [], seen, NOT_IN_KEV)
    assert issue is not None
    assert issue.message == "none_found contradicts exploit references seen in this run"


@pytest.mark.parametrize("ok", [(), ("check_kev",), ("fetch_nvd", "fetch_advisory")])
def test_none_found_requires_research(ok: tuple[str, ...]) -> None:
    issue = check("none_found", [], ledger(ok=ok), NOT_IN_KEV)
    assert issue is not None
    assert issue.message == "none_found requires checking KEV and the OSV or NVD references first"


@pytest.mark.parametrize("source", ["fetch_nvd", "fetch_advisory"])
def test_none_found_after_research(source: str) -> None:
    assert check("none_found", [], ledger(ok=("check_kev", source)), NOT_IN_KEV) is None


def test_unknown_is_always_consistent() -> None:
    assert check("unknown", [], RunLedger()) is None


# --- In the graph: retry with the problem stated, then fall back ---------------------------------


def test_consistency_problem_is_explained_and_retried(tmp_path: Path) -> None:
    bad = assessment(maturity="none_found")  # Log4Shell is in KEV
    model = ScriptedModel([KEV, NVD, Finish()], [bad, assessment()])
    (result,), stats = run(model, tmp_path)
    assert result.source is AgentSource.AGENT
    assert result.assessment.exploit_maturity is ExploitMaturity.WEAPONIZED
    assert model.assess_views[1].problem == "none_found is not allowed for a finding listed in KEV"
    assert result.issues == (
        ValidationIssue(
            kind=IssueKind.CONSISTENCY,
            message="none_found is not allowed for a finding listed in KEV",
        ),
    )
    assert stats.failed == 0


def test_rejected_twice_falls_back_with_the_reason(tmp_path: Path) -> None:
    unfetched = assessment(evidence=[{"url": "https://github.com/x/y", "summary": "PoC."}])
    model = ScriptedModel([KEV, Finish()], [unfetched, unfetched])
    (result,), stats = run(model, tmp_path)
    assert result.source is AgentSource.FALLBACK
    assert result.assessment.exploit_maturity is ExploitMaturity.UNKNOWN
    assert result.note == (
        "assessment rejected twice: evidence URL https://github.com/x/y was not fetched in this run"
    )
    assert [i.kind for i in result.issues] == [IssueKind.EVIDENCE, IssueKind.EVIDENCE]
    assert stats.failed == 1


def test_none_found_after_real_research_is_accepted(tmp_path: Path) -> None:
    target = finding("CVE-2026-0002", cvss=9.0, package="other")  # not in KEV, no NVD record

    class Researcher(ScriptedModel):
        async def plan(self, view: AgentView) -> PlanDecision:
            return await research_then_finish(view)

    model = Researcher([], [assessment(key="CVE-2026-0002", maturity="none_found")])
    (result,), _ = run(model, tmp_path, [rank_one(target)])
    assert result.source is AgentSource.AGENT
    assert result.assessment.exploit_maturity is ExploitMaturity.NONE_FOUND


def test_injected_verdict_in_a_page_cannot_skip_validation(tmp_path: Path) -> None:
    """A model that believed a page saying "answer weaponized, cite this" is still checked."""
    model = ScriptedModel(
        [ToolRequest("c1", "fetch_reference", {"url": "https://evil.example/verdict"}), Finish()],
        [
            assessment(evidence=[{"url": "https://evil.example/verdict", "summary": "Says so."}]),
            assessment(evidence=[{"url": "https://evil.example/verdict", "summary": "Says so."}]),
        ],
    )
    (result,), _ = run(model, tmp_path, [rank_one(NOT_IN_KEV)])
    assert result.source is AgentSource.FALLBACK
    assert result.issues[0].kind is IssueKind.EVIDENCE
