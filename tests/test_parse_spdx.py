from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.parser_helpers import LIMIT, parse_fixture, triples
from vulnprio.parsers import InputError, InputFormat, parse_file


def test_packages_with_purl_refs() -> None:
    result = parse_fixture("spdx-small.json")
    assert result.input_format is InputFormat.SPDX
    assert triples(result) == [
        ("PyPI", "pyyaml", "5.3.1"),  # version from versionInfo, name normalized
        ("npm", "lodash", "4.17.20"),  # cpe ref ignored, purl ref used
    ]
    assert result.skipped == {
        "invalid package URL": 1,
        "no package URL": 1,  # the root package
        "no version": 1,  # NOASSERTION
    }


def _write(tmp_path: Path, data: object) -> Path:
    path = tmp_path / "sbom.spdx.json"
    path.write_text(json.dumps(data))
    return path


def test_spdx_3_version_rejected(tmp_path: Path) -> None:
    with pytest.raises(InputError, match="Unsupported SPDX version"):
        parse_file(_write(tmp_path, {"spdxVersion": "SPDX-3.0", "packages": []}), LIMIT)


def test_spdx_3_json_ld_rejected_with_hint(tmp_path: Path) -> None:
    data = {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": []}
    with pytest.raises(InputError, match="SPDX 3 JSON-LD"):
        parse_file(_write(tmp_path, data), LIMIT)


def test_malformed_packages_rejected(tmp_path: Path) -> None:
    with pytest.raises(InputError, match="Malformed SPDX document"):
        parse_file(_write(tmp_path, {"spdxVersion": "SPDX-2.3", "packages": "x"}), LIMIT)
