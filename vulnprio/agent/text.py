"""Turn a fetched page into plain text for the model.

Scripts, styles and other non-content elements are dropped. When the page has a <main>
or <article> element, only its text is kept, which skips site navigation (GitHub pages
put the useful content there). The result is still untrusted and is wrapped by the
caller.
"""

from __future__ import annotations

from html.parser import HTMLParser

_SKIP = frozenset({"script", "style", "noscript", "template", "svg", "head", "nav", "footer"})
_MAIN = frozenset({"main", "article"})
_BLOCK = frozenset(
    {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "section"}
)


class _Extractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.skip_depth = 0
        self.main_depth = 0
        self.title: list[str] = []
        self.in_title = False
        self.all_text: list[str] = []
        self.main_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "title":
            self.in_title = True
        elif tag in _SKIP:
            self.skip_depth += 1
        elif tag in _MAIN:
            self.main_depth += 1
        if tag in _BLOCK:
            self._add("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self.in_title = False
        elif tag in _SKIP and self.skip_depth:
            self.skip_depth -= 1
        elif tag in _MAIN and self.main_depth:
            self.main_depth -= 1
        if tag in _BLOCK:
            self._add("\n")

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title.append(data)
        elif not self.skip_depth:
            self._add(data)

    def _add(self, text: str) -> None:
        self.all_text.append(text)
        if self.main_depth:
            self.main_text.append(text)


def html_to_text(page: str) -> str:
    parser = _Extractor()
    try:
        parser.feed(page)
        parser.close()
    except (AssertionError, ValueError):  # malformed markup; keep what was parsed
        pass
    body = _squeeze("".join(parser.main_text)) or _squeeze("".join(parser.all_text))
    title = _squeeze("".join(parser.title))
    return f"{title}\n\n{body}".strip() if title else body


def _squeeze(text: str) -> str:
    lines = (" ".join(line.split()) for line in text.splitlines())
    return "\n".join(line for line in lines if line)
