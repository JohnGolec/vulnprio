"""Self-contained HTML report: inline CSS, no scripts, no external resources.

Every interpolated value goes through ``e()`` (html.escape with quotes), and a strict
Content-Security-Policy forbids scripts and remote loads outright, so even an escaping
mistake could not run advisory text as code.
"""

from __future__ import annotations

from html import escape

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

CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"

_CSS = """
:root { --bg:#fff; --fg:#1b1f24; --muted:#59636e; --line:#d1d9e0; --head:#f6f8fa;
  --t1:#b42318; --t2:#b54708; --t3:#175cd3; --t4:#475467; --warn-bg:#fff4e5; }
@media (prefers-color-scheme: dark) {
  :root { --bg:#0d1117; --fg:#e6edf3; --muted:#9198a1; --line:#3d444d; --head:#161b22;
    --t1:#ff7b72; --t2:#f0b72f; --t3:#79c0ff; --t4:#9198a1; --warn-bg:#3b2300; } }
* { box-sizing: border-box; }
body { margin:0; padding:24px 16px; background:var(--bg); color:var(--fg);
  font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif; }
main { max-width:1200px; margin:0 auto; }
h1 { font-size:1.5rem; margin:0 0 4px; } h2 { margin-top:2rem; font-size:1.2rem; }
h3 { font-size:1rem; margin:1.5rem 0 .25rem; }
.muted { color:var(--muted); } code { font-size:.9em; }
.cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(130px,1fr)); gap:8px; }
.card { border:1px solid var(--line); border-radius:8px; padding:8px 12px; }
.card b { display:block; font-size:1.4rem; }
.scroll { overflow-x:auto; }
table { border-collapse:collapse; width:100%; font-size:.875rem; }
th, td { border-bottom:1px solid var(--line); padding:6px 8px; text-align:left;
  vertical-align:top; }
th { background:var(--head); white-space:nowrap; }
.tier { font-weight:600; white-space:nowrap; }
.t1 { color:var(--t1); } .t2 { color:var(--t2); } .t3 { color:var(--t3); } .t4 { color:var(--t4); }
.warn { background:var(--warn-bg); border-radius:8px; padding:8px 12px; }
.label { font-size:.8rem; color:var(--muted); font-style:italic; }
a { color:inherit; }
"""


def e(text: object, limit: int = 2000) -> str:
    return escape(printable(" ".join(str(text).split()), limit), quote=True)


def render_html(report: Report) -> str:
    s = report.summary
    out: list[str] = []
    add = out.append
    add("<!doctype html>")
    add('<html lang="en"><head><meta charset="utf-8">')
    add(f'<meta http-equiv="Content-Security-Policy" content="{CSP}">')
    add('<meta name="viewport" content="width=device-width, initial-scale=1">')
    add('<meta name="referrer" content="no-referrer">')
    add(f"<title>Vulnerability report: {e(s.input_file)}</title>")
    add(f"<style>{_CSS}</style></head><body><main>")

    add(f"<h1>Vulnerability report: {e(s.input_file)}</h1>")
    add(
        f'<p class="muted">Generated {e(report.generated_at.strftime("%Y-%m-%d %H:%M UTC"))} '
        f"by vulnprio {e(report.tool_version)} from {e(s.input_format)} input.</p>"
    )

    add("<h2>Summary</h2>")
    add('<div class="cards">')
    for t in s.tiers:
        add(f'<div class="card"><span class="t{t.tier}">{t.tier} {e(t.label)}</span>'
            f"<b>{t.count}</b></div>")  # fmt: skip
    label = "New findings" if s.diff is not None else "Findings"
    add(f'<div class="card">{label}<b>{s.total_findings}</b></div>')
    add(f'<div class="card">With a fix<b>{s.findings_with_fix}</b></div>')
    add("</div>")
    skipped = ", ".join(f"{n} {reason}" for reason, n in s.skipped_reasons.items())
    add("<ul>")
    if s.diff is not None:
        add(f"<li>{e(diff_text(s.diff))}</li>")
    add(
        f"<li>Components: {s.components_scanned} scanned, {s.components_skipped} skipped"
        + (f" ({e(skipped)})" if skipped else "")
        + (f", {s.duplicates_removed} duplicates removed" if s.duplicates_removed else "")
        + "</li>"
    )
    x = s.explanations
    if x.llm_enabled:
        add(
            f"<li>Explanations: {x.validated} from {e(x.model or 'the LLM')} passed validation, "
            f"{x.retried} requests retried, {x.rejected} rejected by fact checks, "
            f"{x.fell_back} fell back to template text</li>"
        )
    else:
        add(f"<li>Explanations: template text for all {x.requested} (LLM not used)</li>")
    if s.agent is not None:
        add(f"<li>Exploit research (agent): {e(agent_summary_text(s.agent))}</li>")
    th = s.thresholds
    add(
        f"<li>Thresholds: EPSS ≥ {th.epss_probability_threshold} or percentile ≥ "
        f"{th.epss_percentile_threshold} (tier 2); CVSS ≥ {th.cvss_threshold} (tier 3)</li>"
    )
    add("</ul>")
    if s.unavailable_sources or not s.tier1_check_complete or s.lookup_failed_components:
        add('<div class="warn">')
        if s.unavailable_sources:
            add(f"<p>Unavailable sources: {e(', '.join(s.unavailable_sources))}</p>")
        if not s.tier1_check_complete:
            add("<p>OSV or KEV data is missing, so tier 1 may be undercounted.</p>")
        if s.lookup_failed_components:
            add(f"<p>OSV lookup failed for: {e(', '.join(s.lookup_failed_components))}</p>")
        add("</div>")
    add('<div class="scroll"><table><thead><tr><th>Source</th><th>Status</th><th>As of</th>'
        "<th>Version</th><th>Notes</th></tr></thead><tbody>")  # fmt: skip
    for src in s.sources:
        status = "ok" if src.available else "<strong>unavailable</strong>"
        add(
            f"<tr><td>{e(src.name)}</td><td>{status}</td><td>{e(source_as_of(src))}</td>"
            f"<td>{e(src.version)}</td><td>{e(src.detail)}</td></tr>"
        )
    add("</tbody></table></div>")
    if s.warnings:
        add("<details><summary>Input warnings</summary><ul>")
        out.extend(f"<li>{e(w)}</li>" for w in s.warnings)
        add("</ul></details>")

    add("<h2>Top findings</h2>")
    exploit = show_exploit(report)
    if report.top_findings:
        add(_table(report.top_findings, with_reason=True, with_exploit=exploit))
        add("<h2>Explanations</h2>")
        for f in report.top_findings:
            add(
                f'<h3 id="f{f.rank}">{f.rank}. {e(vuln_id(f))} in {e(f.package)} '
                f'{e(f.installed_version)} <span class="tier t{f.tier}">{e(f.tier_label)}</span>'
                "</h3>"
            )
            if f.explanation is not None:
                add(f"<p><strong>Why it matters:</strong> {e(f.explanation.why_it_matters)}</p>")
                add(
                    f"<p><strong>Recommended action:</strong> "
                    f"{e(f.explanation.recommended_action)}</p>"
                )
                add(
                    f'<p class="label">{e(explanation_label(f))} · '
                    f'<a href="{_safe_url(f.advisory_url)}" rel="noopener noreferrer">'
                    f"{e(f.advisory_id)}</a></p>"
                )
            if exploit and f.exploit is not None:
                label = e(exploit_label(f))
                add(f'<p class="label"><strong>Exploit evidence:</strong> {label}</p>')
                if f.exploit.evidence:
                    add("<ul>")
                    for item in f.exploit.evidence:
                        target = safe_link(item.url)
                        link = (
                            f'<a href="{e(target)}" rel="noopener noreferrer">{e(item.url)}</a>'
                            if target
                            else e(item.url)
                        )
                        add(f"<li>{link} — {e(item.summary, 300)}</li>")
                    add("</ul>")
    else:
        add(f"<p>{e(no_findings_text(report))}</p>")

    add("<h2>All other findings</h2>")
    add(
        _table(report.other_findings, with_reason=False)
        if report.other_findings
        else "<p>None.</p>"
    )
    add("</main></body></html>")
    return "\n".join(out) + "\n"


def _table(findings: list[ReportFinding], *, with_reason: bool, with_exploit: bool = False) -> str:
    head = ["#", "Tier", "Package", "Installed", "Vulnerability", "KEV", "EPSS (pctl)", "CVSS",
            "Fixed in"] + (["Reason"] if with_reason else [])  # fmt: skip
    if with_exploit:
        head.append("Exploit (agent)")
    rows = []
    for f in findings:
        cells = [
            str(f.rank),
            f'<span class="tier t{f.tier}">{f.tier} {e(f.tier_label)}</span>',
            e(f.package),
            e(f.installed_version),
            f'<a href="{_safe_url(f.advisory_url)}" rel="noopener noreferrer">{e(vuln_id(f))}</a>',
            e(kev_text(f)),
            e(epss_text(f)),
            e(cvss_text(f)),
            e(fixed_text(f)),
        ]
        if with_reason:
            cells.append(e(reason_text(f)))
        if with_exploit:
            cells.append(e(exploit_text(f)))
        rows.append("<tr>" + "".join(f"<td>{c}</td>" for c in cells) + "</tr>")
    header = "".join(f"<th>{h}</th>" for h in head)
    return (
        f'<div class="scroll"><table><thead><tr>{header}</tr></thead>'
        f"<tbody>{''.join(rows)}</tbody></table></div>"
    )


def _safe_url(url: str) -> str:
    """Only https links to osv.dev are ever emitted (the tool builds them itself)."""
    return e(url) if url.startswith("https://osv.dev/") else "#"
