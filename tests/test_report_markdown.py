from __future__ import annotations

import re
from pathlib import Path

from tests.report_helpers import fixture_report, hostile_report
from vulnprio.report.common import fixed_text
from vulnprio.report.markdown import md, render_markdown


def test_sections_in_required_order(tmp_path: Path) -> None:
    text = render_markdown(fixture_report(tmp_path))
    positions = [
        text.index(h)
        for h in ("## Summary", "## Top findings", "## Explanations", "## All other findings")
    ]
    assert positions == sorted(positions)


def test_summary_contents(tmp_path: Path) -> None:
    text = render_markdown(fixture_report(tmp_path))
    assert "- **Components:** 4 scanned, 0 skipped" in text
    assert "- **Findings:** 20 (20 with a fix available)" in text
    assert "1 Fix now: **2** · 2 Fix soon: **3** · 3 Plan: **3** · 4 Monitor: **12**" in text
    assert "| CISA KEV | ok |" in text
    assert "catalog 2026.12.04" in text
    assert "scores dated 2026-12-04" in text


def test_top_table_has_required_columns_and_rows(tmp_path: Path) -> None:
    text = render_markdown(fixture_report(tmp_path, top=5))
    top = text[text.index("## Top findings") : text.index("## Explanations")]
    header = "| # | Tier | Package | Installed | Vulnerability | KEV | EPSS (pctl) | CVSS "
    assert header + "| Fixed in | Reason |" in top
    rows = [line for line in top.splitlines() if re.match(r"^\| \d+ \|", line)]
    assert len(rows) == 5
    assert rows[0] == (
        "| 1 | 1 Fix now | org.apache.logging.log4j:log4j-core | 2.14.1 | CVE-2021-44228 | yes "
        "| 0.99 (100th) | 10.0 (v3.1) | 2.15.0 | KEV: added 2021-12-10, ransomware use known |"
    )


def test_explanations_are_labelled_template_text(tmp_path: Path) -> None:
    text = render_markdown(fixture_report(tmp_path, top=3))
    assert text.count("_Template text (LLM disabled with --no-llm)_") == 3
    assert "**Recommended action:** Upgrade org.apache.logging.log4j:log4j-core from 2.14.1 " \
           "to 2.15.0." in text  # fmt: skip


def test_other_findings_compact_table_in_rank_order(tmp_path: Path) -> None:
    text = render_markdown(fixture_report(tmp_path, top=5))
    rest = text[text.index("## All other findings") :]
    ranks = [int(m) for m in re.findall(r"^\| (\d+) \|", rest, flags=re.MULTILINE)]
    assert ranks == list(range(6, 21))
    assert "| Reason |" not in rest


def test_untrusted_text_cannot_inject_markup() -> None:
    text = render_markdown(hostile_report())
    assert "<script" not in text
    assert "<img" not in text
    assert re.search(r"(?<!\\)\]\(", text) is None  # no live links or images
    assert "\\[click\\]" in text
    assert "&lt;script&gt;" in text
    assert "\n# not a heading" not in text  # newlines are collapsed


def test_untrusted_pipes_cannot_break_tables() -> None:
    text = render_markdown(hostile_report())
    for line in text.splitlines():
        if line.startswith("| 1 |") or line.startswith("| 2 |"):
            unescaped = re.findall(r"(?<!\\)\|", line)
            expected = 11 if line.startswith("| 1 |") else 10
            assert len(unescaped) == expected, line


def test_md_escape_helper() -> None:
    assert md("a|b") == "a\\|b"
    assert md("[x](y)") == "\\[x\\](y)"
    assert md("<b>&") == "&lt;b&gt;&amp;"
    assert md("line1\nline2\x1b[31m") == "line1 line2?\\[31m"


def test_prerelease_fix_is_labeled_in_tables() -> None:

    f = (
        hostile_report()
        .top_findings[0]
        .model_copy(update={"fixed_version": "1.10.1.rc0", "fixed_version_prerelease": True})
    )
    assert fixed_text(f) == "1.10.1.rc0 (pre-release)"
