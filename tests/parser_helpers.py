"""Helpers shared by the parser tests."""

from __future__ import annotations

from pathlib import Path

from vulnprio.parsers import ParseResult, parse_file

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "parsers"
LIMIT = 50 * 1024 * 1024


def parse_fixture(name: str) -> ParseResult:
    return parse_file(FIXTURES / name, LIMIT)


def triples(result: ParseResult) -> list[tuple[str, str, str]]:
    return [c.key for c in result.components]
