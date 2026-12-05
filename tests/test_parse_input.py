"""Format detection and the file-level safety checks shared by every parser."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.parser_helpers import LIMIT
from vulnprio.parsers import InputError, InputFormat, parse_file


def _write(tmp_path: Path, name: str, content: str | bytes) -> Path:
    path = tmp_path / name
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    return path


def test_oversized_file_rejected(tmp_path: Path) -> None:
    path = _write(tmp_path, "requirements.txt", "requests==2.31.0\n" * 20)
    with pytest.raises(InputError, match="too large"):
        parse_file(path, max_bytes=100)


def test_file_at_limit_accepted(tmp_path: Path) -> None:
    content = "requests==2.31.0\n"
    path = _write(tmp_path, "requirements.txt", content)
    assert len(parse_file(path, max_bytes=len(content)).components) == 1


def test_binary_file_rejected(tmp_path: Path) -> None:
    with pytest.raises(InputError, match="binary"):
        parse_file(_write(tmp_path, "sbom.json", b"\x00\x01\x02"), LIMIT)


def test_non_utf8_rejected(tmp_path: Path) -> None:
    with pytest.raises(InputError, match="not valid UTF-8"):
        parse_file(_write(tmp_path, "requirements.txt", b"requests==1.0\n\xff\n"), LIMIT)


def test_directory_rejected(tmp_path: Path) -> None:
    with pytest.raises(InputError, match="not a regular file"):
        parse_file(tmp_path, LIMIT)


def test_invalid_json_reports_position(tmp_path: Path) -> None:
    with pytest.raises(InputError, match=r"not valid JSON \(line 1"):
        parse_file(_write(tmp_path, "bom.json", '{"bomFormat": "CycloneDX",'), LIMIT)


def test_deeply_nested_json_rejected(tmp_path: Path) -> None:
    depth = 200_000
    with pytest.raises(InputError, match="nested too deeply"):
        parse_file(_write(tmp_path, "bom.json", "[" * depth + "]" * depth), LIMIT)


def test_top_level_must_be_object(tmp_path: Path) -> None:
    with pytest.raises(InputError, match="JSON object"):
        parse_file(_write(tmp_path, "bom.json", "[1, 2]"), LIMIT)


def test_unrecognized_json_rejected(tmp_path: Path) -> None:
    with pytest.raises(InputError, match="Unrecognized JSON"):
        parse_file(_write(tmp_path, "bom.json", '{"hello": "world"}'), LIMIT)


def test_unrecognized_text_rejected(tmp_path: Path) -> None:
    with pytest.raises(InputError, match="Unrecognized input"):
        parse_file(_write(tmp_path, "notes.md", "# Notes\n"), LIMIT)


def test_detection_uses_content_not_extension(tmp_path: Path) -> None:
    path = _write(tmp_path, "sbom.txt", '{"bomFormat": "CycloneDX", "components": []}')
    assert parse_file(path, LIMIT).input_format is InputFormat.CYCLONEDX


def test_utf8_bom_is_tolerated(tmp_path: Path) -> None:
    path = _write(tmp_path, "bom.json", b'\xef\xbb\xbf{"bomFormat": "CycloneDX"}')
    assert parse_file(path, LIMIT).input_format is InputFormat.CYCLONEDX


@pytest.mark.parametrize("name", ["requirements-dev.txt", "deps.txt", "requirements.in"])
def test_requirements_filenames_recognized(tmp_path: Path, name: str) -> None:
    path = _write(tmp_path, name, "requests==2.31.0\n")
    assert parse_file(path, LIMIT).input_format is InputFormat.REQUIREMENTS
