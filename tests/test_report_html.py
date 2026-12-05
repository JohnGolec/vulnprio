from __future__ import annotations

from html.parser import HTMLParser
from pathlib import Path

from tests.report_helpers import fixture_report, hostile_report
from vulnprio.report.html import CSP, render_html

ALLOWED_TAGS = {
    "html", "head", "meta", "title", "style", "body", "main", "h1", "h2", "h3", "p", "ul", "li",
    "div", "span", "b", "strong", "table", "thead", "tbody", "tr", "th", "td", "a", "details",
    "summary",
}  # fmt: skip


class Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []
        self.attrs: list[tuple[str, str, str | None]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)
        self.attrs.extend((tag, name, value) for name, value in attrs)


def _parse(text: str) -> Collector:
    parser = Collector()
    parser.feed(text)
    return parser


def test_hostile_text_is_escaped() -> None:
    text = render_html(hostile_report())
    parsed = _parse(text)
    assert set(parsed.tags) <= ALLOWED_TAGS  # no script, img, iframe, ...
    assert "<script" not in text.lower()
    assert "<img" not in text.lower()
    assert "&lt;script&gt;" in text
    assert "&quot;&gt;&lt;img src=x onerror=alert(1)&gt;|pkg" in text
    for _tag, name, _value in parsed.attrs:
        assert not name.startswith("on"), name  # no event handlers


def test_only_safe_links_and_no_external_resources(tmp_path: Path) -> None:
    for text in (render_html(fixture_report(tmp_path)), render_html(hostile_report())):
        parsed = _parse(text)
        for tag, name, value in parsed.attrs:
            assert name != "src"
            if name == "href":
                assert tag == "a"
                assert value is not None
                assert value.startswith("https://osv.dev/vulnerability/") or value == "#"
        assert "<link" not in text


def test_content_security_policy_blocks_scripts(tmp_path: Path) -> None:
    text = render_html(fixture_report(tmp_path))
    assert f'<meta http-equiv="Content-Security-Policy" content="{CSP}">' in text
    assert "default-src 'none'" in CSP
    assert "script-src" not in CSP  # falls back to default-src 'none'


def test_report_sections_and_counts(tmp_path: Path) -> None:
    text = render_html(fixture_report(tmp_path, top=4))
    positions = [
        text.index(h)
        for h in ("<h2>Summary</h2>", "<h2>Top findings</h2>", "<h2>Explanations</h2>",
                  "<h2>All other findings</h2>")
    ]  # fmt: skip
    assert positions == sorted(positions)
    assert text.count('<h3 id="f') == 4
    assert text.count("Template text (LLM disabled with --no-llm)") == 4
    assert "CVE-2021-44228" in text
