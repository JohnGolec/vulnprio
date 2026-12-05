"""Input parsers: read one SBOM or manifest into a list of normalized components.

The format is detected from the content: JSON documents are recognized by their
top-level keys, and non-JSON text is accepted as a requirements file only when its
name looks like one.
"""

from __future__ import annotations

import json
from pathlib import Path

from vulnprio.parsers import cyclonedx, npm_lock, requirements, spdx
from vulnprio.parsers.common import InputError, InputFormat, ParseResult

__all__ = ["InputError", "InputFormat", "ParseResult", "parse_file", "parse_text"]

_SUPPORTED = "CycloneDX JSON, SPDX 2.x JSON, requirements.txt or package-lock.json"


def parse_file(path: Path, max_bytes: int) -> ParseResult:
    """Read and parse one input file, enforcing the size limit before parsing."""
    return parse_text(read_input(path, max_bytes), filename=path.name)


def read_input(path: Path, max_bytes: int) -> str:
    """Read a file as UTF-8 text, rejecting non-regular, oversized and binary files."""
    try:
        if not path.is_file():
            raise InputError(f"{path} is not a regular file.")
        size = path.stat().st_size
        if size > max_bytes:
            raise _too_large(path, max_bytes)
        with path.open("rb") as handle:
            raw = handle.read(max_bytes + 1)  # never trust stat alone; the file may grow
    except OSError as exc:
        raise InputError(f"Cannot read {path}: {exc.strerror or exc}") from None
    if len(raw) > max_bytes:
        raise _too_large(path, max_bytes)
    if b"\x00" in raw:
        raise InputError(f"{path} looks like a binary file; expected {_SUPPORTED}.")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise InputError(f"{path} is not valid UTF-8 text; expected {_SUPPORTED}.") from None


def parse_text(text: str, filename: str) -> ParseResult:
    """Detect the format of ``text`` and parse it."""
    lowered = filename.lower()
    if text.lstrip().startswith(("{", "[")) or lowered.endswith(".json"):
        return _parse_json(text, filename)
    if _looks_like_requirements(lowered):
        return requirements.parse(text)
    raise InputError(f"Unrecognized input {filename}; expected {_SUPPORTED}.")


def _parse_json(text: str, filename: str) -> ParseResult:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise InputError(
            f"{filename} is not valid JSON (line {exc.lineno}, column {exc.colno}): {exc.msg}"
        ) from None
    except RecursionError:
        raise InputError(f"{filename} is not usable JSON: nested too deeply.") from None

    if not isinstance(data, dict):
        raise InputError(f"{filename}: expected a JSON object at the top level.")
    if data.get("bomFormat") == "CycloneDX":
        return cyclonedx.parse(data)
    if "spdxVersion" in data:
        return spdx.parse(data)
    if "@context" in data and "spdx" in str(data["@context"]).lower():
        raise InputError(
            f"{filename} looks like SPDX 3 JSON-LD, which is not supported; "
            "export SPDX 2.3 JSON instead (syft <target> -o spdx-json)."
        )
    if "lockfileVersion" in data:
        return npm_lock.parse(data)
    raise InputError(f"Unrecognized JSON in {filename}; expected {_SUPPORTED}.")


def _too_large(path: Path, max_bytes: int) -> InputError:
    return InputError(f"{path} is too large; the limit is {max_bytes / (1024 * 1024):g} MB.")


def _looks_like_requirements(lowered_name: str) -> bool:
    return "requirements" in lowered_name or lowered_name.endswith((".txt", ".in"))
