"""Validate the model's assessment before it can reach a report.

1. Schema (guardrail 4): the reply parses as JSON matching ExploitAssessment, and cve_id
   is the finding's id.
2. Evidence (guardrail 4): every evidence URL is one this run fetched (the ledger), so the
   model cannot cite a page it never read or invent a URL.
3. Consistency (guardrail 5), against the scanner's own KEV data and what the run saw:
   - weaponized needs a KEV listing or an exploit URL in the evidence;
   - none_found is rejected for a KEV-listed finding, when the run saw an exploit
     reference, or when the run did not check KEV and the OSV or NVD references;
   - poc_public needs an exploit reference seen in this run (an NVD Exploit tag, an OSV
     EVIDENCE reference, or an exploit-db link);
   - weaponized and poc_public must cite at least one evidence item.

Valid assessments are cleaned: evidence URLs deduplicated, summaries flattened to one
printable line.
"""

from __future__ import annotations

from pydantic import ValidationError

from vulnprio.models import DataState, EnrichedFinding
from vulnprio.parsers.common import printable

from .models import Evidence, ExploitAssessment, ExploitMaturity, IssueKind, ValidationIssue
from .tools import RunLedger, ToolName, normalize_url

MAX_SUMMARY_CHARS = 300


def parse_assessment(raw: str | None, key: str) -> tuple[ExploitAssessment | None, str]:
    """Schema-validate a raw reply. Returns (assessment, "") or (None, problem)."""
    if not raw:
        return None, "empty response"
    try:
        assessment = ExploitAssessment.model_validate_json(raw)
    except ValidationError as exc:
        if any(e["type"] == "json_invalid" for e in exc.errors()):
            return None, "invalid JSON"
        return None, "JSON does not match the schema"
    if assessment.cve_id != key:
        return None, f"cve_id {printable(assessment.cve_id, 64)} does not match the finding"
    return assessment, ""


def check_assessment(
    assessment: ExploitAssessment, finding: EnrichedFinding, ledger: RunLedger
) -> ValidationIssue | None:
    """Evidence and consistency checks. Returns the first problem, or None."""
    for item in assessment.evidence:
        if not ledger.was_fetched(item.url):
            return ValidationIssue(
                kind=IssueKind.EVIDENCE,
                message=f"evidence URL {printable(item.url, 120)} was not fetched in this run",
            )

    label = assessment.exploit_maturity
    in_kev = finding.kev_state is DataState.PRESENT
    cites_exploit = any(ledger.is_exploit_url(e.url) for e in assessment.evidence)

    def inconsistent(message: str) -> ValidationIssue:
        return ValidationIssue(kind=IssueKind.CONSISTENCY, message=message)

    claims_exploit = label in (ExploitMaturity.WEAPONIZED, ExploitMaturity.POC_PUBLIC)
    if claims_exploit and not assessment.evidence:
        return inconsistent(f"{label.value} must cite at least one evidence URL")
    if label is ExploitMaturity.WEAPONIZED and not (in_kev or cites_exploit):
        return inconsistent("weaponized requires a KEV listing or an exploit URL in the evidence")
    if label is ExploitMaturity.POC_PUBLIC and not (cites_exploit or ledger.saw_exploit_signal()):
        return inconsistent(
            "poc_public requires an exploit reference seen in this run "
            "(an NVD Exploit tag, an OSV EVIDENCE reference or an exploit-db page)"
        )
    if label is ExploitMaturity.NONE_FOUND:
        if in_kev:
            return inconsistent("none_found is not allowed for a finding listed in KEV")
        if ledger.saw_exploit_signal():
            return inconsistent("none_found contradicts exploit references seen in this run")
        researched = ledger.succeeded(ToolName.CHECK_KEV) and (
            ledger.succeeded(ToolName.FETCH_ADVISORY) or ledger.succeeded(ToolName.FETCH_NVD)
        )
        if not researched:
            return inconsistent(
                "none_found requires checking KEV and the OSV or NVD references first"
            )
    return None


def validate_assessment(
    raw: str | None, key: str, finding: EnrichedFinding, ledger: RunLedger
) -> tuple[ExploitAssessment | None, ValidationIssue | None]:
    """All checks. Returns (cleaned assessment, None) or (None, issue)."""
    assessment, problem = parse_assessment(raw, key)
    if assessment is None:
        return None, ValidationIssue(kind=IssueKind.SCHEMA, message=problem)
    issue = check_assessment(assessment, finding, ledger)
    if issue is not None:
        return None, issue
    return clean(assessment), None


def clean(assessment: ExploitAssessment) -> ExploitAssessment:
    seen: set[str] = set()
    evidence: list[Evidence] = []
    for item in assessment.evidence:
        url = normalize_url(item.url)
        if url in seen:
            continue
        seen.add(url)
        summary = printable(" ".join(item.summary.split()), MAX_SUMMARY_CHARS)
        evidence.append(Evidence(url=url, summary=summary or "No summary."))
    return assessment.model_copy(update={"evidence": evidence})
