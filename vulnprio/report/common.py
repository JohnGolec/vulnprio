"""Cell text shared by the Markdown and HTML reports. Returns plain text; each renderer
escapes it for its own format."""

from __future__ import annotations

import re

from vulnprio.models import SourceStatus
from vulnprio.report.model import DiffSummary, Report, ReportAgentSummary, ReportFinding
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


# --- Agent exploit research ---------------------------------------------------------------

MATURITY_TEXT = {
    "weaponized": "weaponized",
    "poc_public": "PoC public",
    "none_found": "none found",
    "unknown": "unknown",
}
# Characters a link target may contain, so it cannot break out of Markdown or HTML.
_SAFE_URL = re.compile(r"^https://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{1,2000}$")


def show_exploit(report: Report) -> bool:
    """The Exploit column and evidence appear only when the agent ran."""
    return report.summary.agent is not None and report.summary.agent.ran


def exploit_text(f: ReportFinding) -> str:
    x = f.exploit
    if x is None:
        return "-"
    if x.source == "fallback":
        return "unknown (agent failed)"
    return f"{MATURITY_TEXT.get(x.exploit_maturity, x.exploit_maturity)} ({x.confidence})"


def exploit_label(f: ReportFinding) -> str:
    """The line introducing a finding's evidence; marks it as agent output."""
    x = f.exploit
    if x is None:
        return ""
    if x.source == "fallback":
        return f"Agent exploit research failed ({x.note}); exploit maturity unknown."
    maturity = MATURITY_TEXT.get(x.exploit_maturity, x.exploit_maturity)
    return (
        f"Agent output: exploit maturity {maturity}, {x.confidence} confidence. Checked "
        "against the pages it fetched and KEV; it does not change the tier."
    )


def agent_summary_text(a: ReportAgentSummary) -> str:
    if not a.ran:
        return f"not run ({a.note})"
    if not a.researched:
        return "no top findings to research"
    labels = ", ".join(f"{n} {MATURITY_TEXT.get(k, k)}" for k, n in a.by_label.items())
    return (
        f"{a.researched} top findings researched by {a.model or 'the agent'} "
        f"(up to {a.max_steps} tool calls each): {labels}; {a.failed} failed and fell back "
        "to unknown. Labels never change tiers."
    )


def safe_link(url: str) -> str | None:
    """The URL when it is safe to emit as a link target, else None (shown as text)."""
    return url if _SAFE_URL.match(url) else None
