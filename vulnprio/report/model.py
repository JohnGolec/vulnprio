"""The report data model. The JSON output is this model serialized; Markdown and HTML
render from it, so all three formats always carry the same data.

The schema is versioned (``schema_version``) and published as docs/report.schema.json.
Additive changes bump the minor version; renames or removals bump the major version.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from vulnprio.agent.models import AgentResult
from vulnprio.config import ScoringConfig
from vulnprio.diff import DiffResult
from vulnprio.explain import (
    Explanation,
    ExplanationStats,
    fixed_version_display,
    fixed_version_is_prerelease,
)
from vulnprio.models import Component, DataState, SourceStatus
from vulnprio.parsers.common import ParseResult
from vulnprio.scoring import RankedFinding, Tier, tier_counts

SCHEMA_VERSION = "1.2"
MAX_LISTED_FAILURES = 50


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class TierCount(_Model):
    tier: int = Field(ge=1, le=4)
    label: str
    count: int = Field(ge=0)


class ReportExplanation(_Model):
    why_it_matters: str
    recommended_action: str
    source: str = Field(description='"llm" (validated model output) or "template"')
    note: str = ""


def _absent(value: object) -> bool:
    return value is None


class ReportEvidence(_Model):
    url: str = Field(description="A page the agent fetched in this run")
    summary: str = Field(description="One sentence written by the agent (model output)")


class ReportExploit(_Model):
    """Exploit research by the --agent research agent. Never affects tier or rank."""

    exploit_maturity: str = Field(description="weaponized, poc_public, none_found or unknown")
    confidence: str = Field(description="high, medium or low")
    evidence: list[ReportEvidence]
    source: str = Field(
        description='"agent" (passed the evidence and consistency checks) or "fallback" '
        '(the agent failed; exploit_maturity is "unknown" and note says why)'
    )
    note: str = ""


class ReportAgentSummary(_Model):
    """Present when the scan ran with --agent."""

    ran: bool = Field(description="False when --agent was ignored; note says why")
    note: str = ""
    model: str | None = None
    max_steps: int | None = None
    researched: int = Field(default=0, description="Top findings the agent researched")
    by_label: dict[str, int] = Field(
        default_factory=dict, description="Results per exploit_maturity, failures included"
    )
    failed: int = Field(default=0, description='Runs that failed and fell back to "unknown"')


class ReportFinding(_Model):
    rank: int
    tier: int = Field(ge=1, le=4)
    tier_label: str
    rule: str = Field(description="kev, epss_probability, epss_percentile, cvss or default")
    reason: str
    caveats: list[str]
    package: str
    ecosystem: str
    installed_version: str
    purl: str
    advisory_id: str
    cve_id: str | None
    aliases: list[str]
    summary: str = Field(description="Third-party advisory text; treat as untrusted")
    advisory_url: str
    advisory_complete: bool
    kev: bool | None = Field(description="null when there is no CVE or KEV was unavailable")
    kev_state: str
    kev_date_added: str | None
    kev_ransomware_use: bool | None
    epss: float | None
    epss_percentile: float | None
    epss_state: str
    cvss_score: float | None
    cvss_version: str | None
    cvss_severity: str | None
    cvss_vector: str | None
    fixed_version: str | None = Field(description="null when no fix is available")
    fixed_version_prerelease: bool = Field(
        default=False,
        description="True when the only known fix is a pre-release (alpha, beta, rc, dev); "
        "upgrade to the first stable release after it",
    )
    fix_available: bool
    explanation: ReportExplanation | None = Field(
        default=None, description="Present for the top findings only"
    )
    exploit: ReportExploit | None = Field(
        default=None,
        exclude_if=_absent,
        description="Agent exploit research; top findings only, and only with --agent",
    )


class DiffSummary(_Model):
    """Present when the scan compared the input with a baseline (--diff)."""

    baseline_file: str = Field(description="File name only, never the full path")
    baseline_format: str
    baseline_components: int
    new_findings: int = Field(description="Not in the baseline; the only findings listed")
    existing_findings: int = Field(description="Also in the baseline; left out of this report")
    resolved_findings: int = Field(description="In the baseline only")
    baseline_lookup_failed_components: list[str] = Field(
        description="Baseline components OSV could not be queried for (first 50); their "
        "vulnerabilities are reported as new"
    )


class ReportSummary(_Model):
    input_file: str = Field(description="File name only, never the full path")
    input_format: str
    components_scanned: int
    components_skipped: int
    skipped_reasons: dict[str, int]
    duplicates_removed: int
    total_findings: int
    tiers: list[TierCount]
    findings_with_fix: int
    sources: list[SourceStatus]
    unavailable_sources: list[str]
    lookup_failed_components: list[str] = Field(
        description="Components OSV could not be queried for (first 50)"
    )
    tier1_check_complete: bool = Field(
        description="False when OSV or KEV data is missing, so tier 1 could be undercounted"
    )
    thresholds: ScoringConfig
    explanations: ExplanationStats
    warnings: list[str]
    diff: DiffSummary | None = Field(
        default=None, description="Set with --diff; findings and tiers then cover new ones only"
    )
    agent: ReportAgentSummary | None = Field(
        default=None, exclude_if=_absent, description="Set with --agent"
    )


class Report(_Model):
    schema_version: str = SCHEMA_VERSION
    tool_version: str
    generated_at: datetime
    summary: ReportSummary
    top_findings: list[ReportFinding]
    other_findings: list[ReportFinding]

    @property
    def tier1_count(self) -> int:
        return next(t.count for t in self.summary.tiers if t.tier == Tier.FIX_NOW)


def build_report(
    *,
    input_name: str,
    parsed: ParseResult,
    sources: Sequence[SourceStatus],
    failed_components: Sequence[Component],
    ranked: Sequence[RankedFinding],
    top: int,
    explanations: Sequence[Explanation],  # one per top finding, in rank order
    explanation_stats: ExplanationStats,
    thresholds: ScoringConfig,
    tool_version: str,
    generated_at: datetime,
    diff: DiffSummary | None = None,
    agent_results: Sequence[AgentResult] = (),  # none, or one per top finding in rank order
    agent: ReportAgentSummary | None = None,
) -> Report:
    top_ranked, rest = ranked[:top], ranked[top:]
    if len(explanations) != len(top_ranked):
        raise ValueError("need exactly one explanation per top finding, in rank order")
    if agent_results and len(agent_results) != len(top_ranked):
        raise ValueError("need no agent results, or one per top finding in rank order")
    exploits: list[AgentResult | None] = list(agent_results) or [None] * len(top_ranked)
    counts = tier_counts(ranked)
    osv_ok = not failed_components
    kev_ok = all(s.available for s in sources if s.name == "CISA KEV")
    summary = ReportSummary(
        input_file=input_name,
        input_format=parsed.input_format.value,
        components_scanned=len(parsed.components),
        components_skipped=parsed.skipped_total,
        skipped_reasons=dict(parsed.skipped),
        duplicates_removed=parsed.duplicates,
        total_findings=len(ranked),
        tiers=[TierCount(tier=int(t), label=t.label, count=counts[t]) for t in Tier],
        findings_with_fix=sum(1 for r in ranked if r.fix_available),
        sources=list(sources),
        unavailable_sources=[s.name for s in sources if not s.available],
        lookup_failed_components=[
            f"{c.name}@{c.version}" for c in failed_components[:MAX_LISTED_FAILURES]
        ],
        tier1_check_complete=osv_ok and kev_ok,
        thresholds=thresholds,
        explanations=explanation_stats,
        warnings=list(parsed.warnings),
        diff=diff,
        agent=agent,
    )
    return Report(
        tool_version=tool_version,
        generated_at=generated_at,
        summary=summary,
        top_findings=[
            _finding(r, e, a) for r, e, a in zip(top_ranked, explanations, exploits, strict=True)
        ],
        other_findings=[_finding(r, None) for r in rest],
    )


def exploit_from_result(result: AgentResult) -> ReportExploit:
    a = result.assessment
    return ReportExploit(
        exploit_maturity=a.exploit_maturity.value,
        confidence=a.confidence.value,
        evidence=[ReportEvidence(url=e.url, summary=e.summary) for e in a.evidence],
        source=result.source.value,
        note=result.note,
    )


def _finding(
    ranked: RankedFinding, explanation: Explanation | None, agent_result: AgentResult | None = None
) -> ReportFinding:
    finding = ranked.finding
    match = finding.match
    advisory = match.advisory
    component = match.component
    kev_known = finding.kev_state in (DataState.PRESENT, DataState.NOT_FOUND)
    return ReportFinding(
        rank=ranked.rank,
        tier=int(ranked.tier),
        tier_label=ranked.tier.label,
        rule=ranked.rule.value,
        reason=ranked.reason,
        caveats=list(ranked.caveats),
        package=component.name,
        ecosystem=component.ecosystem.value,
        installed_version=component.version,
        purl=component.purl,
        advisory_id=advisory.id,
        cve_id=advisory.cve_id,
        aliases=list(advisory.aliases),
        summary=advisory.summary,
        advisory_url=advisory.url,
        advisory_complete=advisory.complete,
        kev=(finding.kev is not None) if kev_known else None,
        kev_state=finding.kev_state.value,
        kev_date_added=finding.kev.date_added.isoformat() if finding.kev else None,
        kev_ransomware_use=finding.kev.ransomware_use if finding.kev else None,
        epss=finding.epss.probability if finding.epss else None,
        epss_percentile=finding.epss.percentile if finding.epss else None,
        epss_state=finding.epss_state.value,
        cvss_score=finding.cvss.base_score if finding.cvss else None,
        cvss_version=finding.cvss.version if finding.cvss else None,
        cvss_severity=finding.cvss.severity if finding.cvss else None,
        cvss_vector=finding.cvss.vector if finding.cvss else None,
        fixed_version=fixed_version_display(match),
        fixed_version_prerelease=fixed_version_is_prerelease(match),
        fix_available=ranked.fix_available,
        explanation=(
            ReportExplanation(
                why_it_matters=explanation.why_it_matters,
                recommended_action=explanation.recommended_action,
                source=explanation.source.value,
                note=explanation.note,
            )
            if explanation
            else None
        ),
        exploit=exploit_from_result(agent_result) if agent_result is not None else None,
    )


def build_diff_summary(
    baseline_name: str,
    baseline: ParseResult,
    failed_components: Sequence[Component],
    result: DiffResult,
) -> DiffSummary:
    return DiffSummary(
        baseline_file=baseline_name,
        baseline_format=baseline.input_format.value,
        baseline_components=len(baseline.components),
        new_findings=len(result.new),
        existing_findings=result.existing,
        resolved_findings=result.resolved,
        baseline_lookup_failed_components=[
            f"{c.name}@{c.version}" for c in failed_components[:MAX_LISTED_FAILURES]
        ],
    )


def report_exit_code(report: Report) -> int:
    """The CLI's exit code for a report: 1 with tier-1 findings; otherwise 2 when the tier-1
    check was incomplete (OSV or KEV data missing), else 0."""
    if report.tier1_count:
        return 1
    return 0 if report.summary.tier1_check_complete else 2
