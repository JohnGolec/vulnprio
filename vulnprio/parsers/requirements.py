"""requirements.txt parser. Only exact pins (``name==version``) are used.

Unpinned lines are skipped with a warning, because without an exact version there is
no reliable vulnerability match. Includes (``-r``, ``-c``) are not followed: the tool
reads only the file it was given.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from vulnprio.parsers.common import Collector, InputFormat, ParseResult, printable

SKIP_UNPINNED = "unpinned requirement"
SKIP_NOT_PYPI = "not a PyPI requirement"
SKIP_UNRECOGNIZED = "unrecognized line"

_COMMENT = re.compile(r"(^|\s)#.*$")
# Per-requirement options such as --hash=sha256:... that follow the specifier.
_TRAILING_OPTIONS = re.compile(r"\s+--?[A-Za-z].*$")
_REQUIREMENT = re.compile(
    r"^(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(?P<spec>.*)$"
)
_EXACT_PIN = re.compile(r"^===?\s*(?P<version>[A-Za-z0-9][A-Za-z0-9._+!-]*)$")
# Options that can hide or replace components, so the user should hear about them.
_WARN_OPTIONS = ("-r", "--requirement", "-c", "--constraint", "-e", "--editable")


def parse(text: str) -> ParseResult:
    collector = Collector()
    for lineno, raw_line in _logical_lines(text):
        line = _COMMENT.sub("", raw_line).strip()
        if not line:
            continue

        if line.startswith("-"):
            option = line.split(maxsplit=1)[0].split("=", 1)[0]
            if option in _WARN_OPTIONS:
                collector.warn(f"line {lineno}: ignored {printable(option, 20)} (not followed)")
                if option in ("-e", "--editable"):
                    collector.skip(SKIP_NOT_PYPI)
            continue  # index URLs and other global options do not name packages

        line = line.split(";", 1)[0]  # environment markers cannot be evaluated here
        line = _TRAILING_OPTIONS.sub("", line).strip()

        if "://" in line or "@" in line or line.startswith((".", "/")):
            collector.warn(f"line {lineno}: skipped URL or path requirement")
            collector.skip(SKIP_NOT_PYPI)
            continue

        match = _REQUIREMENT.match(line)
        if match is None:
            collector.warn(f"line {lineno}: unrecognized: {printable(line, 60)}")
            collector.skip(SKIP_UNRECOGNIZED)
            continue

        name = match["name"]
        pin = _EXACT_PIN.match(match["spec"].strip())
        if pin is None:
            collector.warn(f"line {lineno}: {printable(name, 60)} is not pinned with ==; skipped")
            collector.skip(SKIP_UNPINNED)
            continue
        collector.add_package("pypi", None, name, pin["version"])
    return collector.result(InputFormat.REQUIREMENTS)


def _logical_lines(text: str) -> Iterator[tuple[int, str]]:
    """Join backslash-continued lines, yielding (first line number, joined text)."""
    parts: list[str] = []
    start = 0
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not parts:
            start = lineno
        if line.endswith("\\"):
            parts.append(line[:-1])
            continue
        parts.append(line)
        yield start, " ".join(parts)
        parts = []
    if parts:
        yield start, " ".join(parts)
