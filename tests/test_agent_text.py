"""Turning fetched HTML into plain text."""

from __future__ import annotations

from vulnprio.agent.text import html_to_text


def test_drops_scripts_styles_and_navigation() -> None:
    html = """<html><head><title>PoC for CVE-2021-44228</title><style>p{}</style></head>
    <body><nav>Sign in Pricing</nav><script>alert(1)</script>
    <p>Working exploit &amp; detection notes.</p><footer>Terms</footer></body></html>"""
    text = html_to_text(html)
    assert text == "PoC for CVE-2021-44228\n\nWorking exploit & detection notes."


def test_prefers_main_content() -> None:
    html = "<body><div>Menu Menu</div><main><h1>README</h1><p>Usage: run poc.py</p></main></body>"
    assert html_to_text(html) == "README\nUsage: run poc.py"


def test_malformed_markup_keeps_what_parsed() -> None:
    assert "exploit" in html_to_text("<p>exploit <b>code</p></div></div><<<")
