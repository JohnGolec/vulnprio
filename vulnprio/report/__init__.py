"""Report writers: Markdown, JSON and HTML, all rendered from one Report model."""

from __future__ import annotations

from vulnprio.report.html import render_html
from vulnprio.report.json_out import render_json
from vulnprio.report.markdown import render_markdown
from vulnprio.report.model import Report, build_report

RENDERERS = {"md": render_markdown, "json": render_json, "html": render_html}

__all__ = ["RENDERERS", "Report", "build_report", "render_html", "render_json", "render_markdown"]
