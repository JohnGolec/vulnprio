"""Markdown report.

Every value that comes from an input file or an API (package names, advisory text) is
escaped: pipes would break tables, brackets could form links or tracking images, and raw
HTML is rendered by some Markdown viewers.
"""

from __future__ import annotations

import html

from vulnprio.parsers.common import printable
from vulnprio.report.common import (
    agent_summary_text,
    cvss_text,
    diff_text,
    epss_text,
    explanation_label,
    exploit_label,
    exploit_text,
    fixed_text,
    kev_text,
    no_findings_text,
    reason_text,
    safe_link,
    show_exploit,
    source_as_of,
    vuln_id,
)
from vulnprio.report.model import Report, ReportFinding

_MD_SPECIAL = str.maketrans({c: "\\" + c for c in "\\`*_[]|~"})


def md(text: object, limit: int = 1000) -> str:
    """Escape untrusted text for inline Markdown: one line, no markup, no HTML."""
    flat = printable(" ".join(str(text).split()), limit)
    return html.escape(flat, quote=False).translate(_MD_SPECIAL)


def render_markdown(report: Report) -> str:
    s = report.summary
    lines: list[str] = []
    add = lines.append

    add(f"# Vulnerability report: {md(s.input_file)}")
    add("")
    add(
        f"Generated {report.generated_at.strftime('%Y-%m-%d %H:%M UTC')} by vulnprio "
        f"{md(report.tool_version)} from {md(s.input_format)} input."
    )
    add("")

    add("## Summary")
    add("")
    skipped = ", ".join(f"{n} {md(reason)}" for reason, n in s.skipped_reasons.items())
    add(
        f"- **Components:** {s.components_scanned} scanned, {s.components_skipped} skipped"
        + (f" ({skipped})" if skipped else "")
        + (f", {s.duplicates_removed} duplicates removed" if s.duplicates_removed else "")
    )
    if s.diff is not None:
        add(f"- **Diff:** {md(diff_text(s.diff))}")
    label = "New findings" if s.diff is not None else "Findings"
    add(f"- **{label}:** {s.total_findings} ({s.findings_with_fix} with a fix available)")
    add("- **By tier:** " + " · ".join(f"{t.tier} {t.label}: **{t.count}**" for t in s.tiers))
    e = s.explanations
    if e.llm_enabled:
        add(
            f"- **Explanations:** {e.validated} from {md(e.model or 'the LLM')} passed "
            f"validation, {e.retried} requests retried, {e.rejected} rejected by fact checks, "
            f"{e.fell_back} fell back to template text"
        )
    else:
        add(f"- **Explanations:** template text for all {e.requested} (LLM not used)")
    if s.agent is not None:
        add(f"- **Exploit research (agent):** {md(agent_summary_text(s.agent))}")
    t = s.thresholds
    add(
        f"- **Thresholds:** EPSS ≥ {t.epss_probability_threshold} or percentile ≥ "
        f"{t.epss_percentile_threshold} (tier 2); CVSS ≥ {t.cvss_threshold} (tier 3)"
    )
    if s.unavailable_sources:
        add(f"- **Unavailable sources:** {md(', '.join(s.unavailable_sources))}")
    if not s.tier1_check_complete:
        add("- **Warning:** OSV or KEV data is missing, so tier 1 may be undercounted.")
    if s.lookup_failed_components:
        add(f"- **OSV lookup failed for:** {md(', '.join(s.lookup_failed_components))}")
    add("")
    add("| Source | Status | As of | Version | Notes |")
    add("|---|---|---|---|---|")
    for src in s.sources:
        status = "ok" if src.available else "**unavailable**"
        add(
            f"| {md(src.name)} | {status} | {source_as_of(src)} | {md(src.version)} "
            f"| {md(src.detail)} |"
        )
    if s.warnings:
        add("")
        add("<details><summary>Input warnings</summary>")
        add("")
        lines.extend(f"- {md(w)}" for w in s.warnings)
        add("")
        add("</details>")
    add("")

    add("## Top findings")
    add("")
    exploit = show_exploit(report)
    if report.top_findings:
        add("| # | Tier | Package | Installed | Vulnerability | KEV | EPSS (pctl) | CVSS "
            "| Fixed in | Reason |" + (" Exploit (agent) |" if exploit else ""))  # fmt: skip
        add("|---|---|---|---|---|---|---|---|---|---|" + ("---|" if exploit else ""))
        lines.extend(_top_row(f, exploit=exploit) for f in report.top_findings)
    else:
        add(no_findings_text(report))
    add("")

    if report.top_findings:
        add("## Explanations")
        add("")
        for f in report.top_findings:
            add(
                f"### {f.rank}. {md(vuln_id(f))} in {md(f.package)} {md(f.installed_version)} "
                f"({f.tier_label})"
            )
            add("")
            if f.explanation is not None:
                add(f"**Why it matters:** {md(f.explanation.why_it_matters)}")
                add("")
                add(f"**Recommended action:** {md(f.explanation.recommended_action)}")
                add("")
                link = (
                    f"<{f.advisory_url}>" if f.advisory_url.startswith("https://osv.dev/") else ""
                )
                add(f"_{md(explanation_label(f))}_ · Advisory: {md(f.advisory_id)} {link}".rstrip())
            if exploit and f.exploit is not None:
                add("")
                add(f"**Exploit evidence:** _{md(exploit_label(f))}_")
                if f.exploit.evidence:
                    add("")
                for item in f.exploit.evidence:
                    target = safe_link(item.url)
                    shown = f"<{target}>" if target else md(item.url, 300)
                    add(f"- {shown} — {md(item.summary, 300)}")
            add("")

    add("## All other findings")
    add("")
    if report.other_findings:
        add("| # | Tier | Package | Installed | Vulnerability | KEV | EPSS (pctl) | CVSS "
            "| Fixed in |")  # fmt: skip
        add("|---|---|---|---|---|---|---|---|---|")
        lines.extend(_other_row(f) for f in report.other_findings)
    else:
        add("None.")
    add("")
    return "\n".join(lines)


def _top_row(f: ReportFinding, *, exploit: bool = False) -> str:
    return (
        f"| {f.rank} | {f.tier} {f.tier_label} | {md(f.package)} | {md(f.installed_version)} "
        f"| {md(vuln_id(f))} | {kev_text(f)} | {epss_text(f)} | {cvss_text(f)} "
        f"| {md(fixed_text(f))} | {md(reason_text(f))} |"
        + (f" {md(exploit_text(f))} |" if exploit else "")
    )


def _other_row(f: ReportFinding) -> str:
    return (
        f"| {f.rank} | {f.tier} {f.tier_label} | {md(f.package)} | {md(f.installed_version)} "
        f"| {md(vuln_id(f))} | {kev_text(f)} | {epss_text(f)} | {cvss_text(f)} "
        f"| {md(fixed_text(f))} |"
    )
