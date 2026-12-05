from __future__ import annotations

from pathlib import Path

from tests.parser_helpers import LIMIT, parse_fixture, triples
from vulnprio.parsers import InputFormat, parse_file


def test_only_exact_pins_are_used() -> None:
    result = parse_fixture("requirements-sample.txt")
    assert result.input_format is InputFormat.REQUIREMENTS
    assert triples(result) == [
        ("PyPI", "cryptography", "41.0.0"),  # continuation lines and hashes stripped
        ("PyPI", "django", "3.2.0"),  # trailing comment stripped
        ("PyPI", "pyyaml", "5.3.1"),  # === pin
        ("PyPI", "requests", "2.31.0"),
        ("PyPI", "urllib3", "1.26.5"),  # extras and marker stripped
        ("PyPI", "zope-interface", "5.4.0"),
    ]
    assert result.duplicates == 1
    assert result.skipped == {
        "not a PyPI requirement": 2,  # -e git+... and a direct URL
        "unpinned requirement": 3,  # >=, bare name, == wildcard
        "unrecognized line": 1,
    }


def test_unpinned_and_ignored_lines_warn_with_line_numbers() -> None:
    warnings = parse_fixture("requirements-sample.txt").warnings
    assert "line 3: ignored -r (not followed)" in warnings
    assert "line 11: flask is not pinned with ==; skipped" in warnings
    assert "line 12: numpy is not pinned with ==; skipped" in warnings
    assert "line 13: pandas is not pinned with ==; skipped" in warnings
    assert len(warnings) == 7
    assert not any("index-url" in w for w in warnings)  # harmless options are silent


def test_control_characters_are_not_echoed(tmp_path: Path) -> None:
    path = tmp_path / "requirements.txt"
    path.write_text("\x1b[31m!evil\n")
    result = parse_file(path, LIMIT)
    assert result.skipped == {"unrecognized line": 1}
    assert all("\x1b" not in w for w in result.warnings)


def test_warnings_are_capped(tmp_path: Path) -> None:
    path = tmp_path / "requirements.txt"
    path.write_text("".join(f"pkg{i}>=1\n" for i in range(200)))
    result = parse_file(path, LIMIT)
    assert result.skipped == {"unpinned requirement": 200}
    assert len(result.warnings) == 51
    assert result.warnings[-1] == "... and 150 more warnings"


def test_empty_file(tmp_path: Path) -> None:
    path = tmp_path / "requirements.txt"
    path.write_text("")
    result = parse_file(path, LIMIT)
    assert result.components == ()
    assert result.warnings == ()
