"""Cell text shared by the Markdown and HTML reports. Returns plain text; each renderer
escapes it for its own format."""

from __future__ import annotations

from vulnprio.models import SourceStatus
from vulnprio.report.model import DiffSummary, Report, ReportFinding
from vulnprio.scoring import format_percentile, format_probability

NO_FIX = "no fix available"


def vuln_id(f: ReportFinding) -> str:
    return f.cve_id or f.advisory_id


def kev_text(f: ReportFinding) -> str:
    if f.kev is True:
        return "yes"
    if f.kev is False:
        return "no"
    return "n/a (no CVE)" if f.kev_state == "no CVE" else "unavailable"


def epss_text(f: ReportFinding) -> str:
    if f.epss is None or f.epss_percentile is None:
        return {"no CVE": "n/a (no CVE)", "not found": "no score"}.get(f.epss_state, f.epss_state)
    return f"{format_probability(f.epss)} ({format_percentile(f.epss_percentile)})"


def cvss_text(f: ReportFinding) -> str:
    if f.cvss_score is None:
        return "none"
    return f"{f.cvss_score:.1f} (v{f.cvss_version})"


def fixed_text(f: ReportFinding) -> str:
    if f.fixed_version is None:
        return NO_FIX
    return f.fixed_version + (" (pre-release)" if f.fixed_version_prerelease else "")


def diff_text(d: DiffSummary) -> str:
    """One line describing a --diff comparison. Plain text; callers escape it."""
    text = (
        f"Compared with baseline {d.baseline_file} ({d.baseline_format}, "
        f"{d.baseline_components} components): {d.new_findings} new, "
        f"{d.existing_findings} already in the baseline and left out of this report, "
        f"{d.resolved_findings} resolved"
    )
    if d.baseline_lookup_failed_components:
        text += (
            f"; OSV lookup failed for {len(d.baseline_lookup_failed_components)} baseline "
            "components, so their vulnerabilities count as new"
        )
    return text


def no_findings_text(report: Report) -> str:
    if report.summary.diff is not None:
        return "No new vulnerabilities compared with the baseline."
    return "No known vulnerabilities found."


def reason_text(f: ReportFinding) -> str:
    return f.reason + (f" [{'; '.join(f.caveats)}]" if f.caveats else "")


def source_as_of(s: SourceStatus) -> str:
    return s.as_of.strftime("%Y-%m-%d %H:%M UTC") if s.as_of else "-"


def explanation_label(f: ReportFinding) -> str:
    e = f.explanation
    if e is None:
        return ""
    if e.source == "llm":
        return "LLM explanation (checked against the source data)"
    return "Template text" + (f" ({e.note})" if e.note else "")
