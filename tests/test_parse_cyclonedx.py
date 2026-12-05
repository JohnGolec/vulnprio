from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.parser_helpers import LIMIT, parse_fixture, triples
from vulnprio.parsers import InputError, InputFormat, parse_file


def test_components_normalized_sorted_and_deduplicated() -> None:
    result = parse_fixture("cyclonedx-small.json")
    assert result.input_format is InputFormat.CYCLONEDX
    assert triples(result) == [
        ("Go", "golang.org/x/net", "v0.17.0"),
        ("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"),
        ("PyPI", "flask", "2.2.0"),  # version taken from the component, not the purl
        ("PyPI", "jinja2", "3.1.2"),  # PEP 503 normalized
        ("PyPI", "requests", "2.31.0"),
        ("npm", "@babel/core", "7.20.0"),
        ("npm", "child", "0.1.0"),  # nested component
        ("npm", "parent", "1.0.0"),
    ]
    assert result.duplicates == 1
    assert result.skipped == {
        "no package URL": 1,
        "no version": 1,
        "unsupported ecosystem: deb": 1,
    }


def test_metadata_component_is_not_a_dependency() -> None:
    result = parse_fixture("cyclonedx-small.json")
    assert all(c.name != "demo-app" for c in result.components)


def test_purls_are_canonical_without_qualifiers() -> None:
    purls = {c.name: c.purl for c in parse_fixture("cyclonedx-small.json").components}
    assert purls["requests"] == "pkg:pypi/requests@2.31.0"
    assert purls["@babel/core"] == "pkg:npm/%40babel/core@7.20.0"
    assert purls["flask"] == "pkg:pypi/flask@2.2.0"


def test_parsing_is_deterministic() -> None:
    assert parse_fixture("cyclonedx-small.json") == parse_fixture("cyclonedx-small.json")


def _write(tmp_path: Path, data: object) -> Path:
    path = tmp_path / "bom.json"
    path.write_text(json.dumps(data))
    return path


def test_purl_spellings_deduplicate(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        {
            "bomFormat": "CycloneDX",
            "components": [
                {"name": "a", "purl": "pkg:pypi/Foo_Bar@1.0"},
                {"name": "b", "purl": "pkg:pypi/foo-bar@1.0"},
                {"name": "c", "purl": "pkg:maven/no-group@1.0"},
                {"name": "d", "purl": "pkg:pypi/bad@has space"},
            ],
        },
    )
    result = parse_file(path, LIMIT)
    assert triples(result) == [("PyPI", "foo-bar", "1.0")]
    assert result.duplicates == 1
    assert result.skipped == {"invalid package URL": 1, "invalid version": 1}


@pytest.mark.parametrize(
    "data",
    [
        {"bomFormat": "CycloneDX", "components": {"not": "a list"}},
        {"bomFormat": "CycloneDX", "components": [{"name": "x", "version": 1.0}]},
        {"bomFormat": "CycloneDX", "components": ["just a string"]},
    ],
)
def test_malformed_structure_rejected(tmp_path: Path, data: object) -> None:
    with pytest.raises(InputError, match="Malformed CycloneDX SBOM"):
        parse_file(_write(tmp_path, data), LIMIT)


def test_empty_bom_has_no_components(tmp_path: Path) -> None:
    result = parse_file(_write(tmp_path, {"bomFormat": "CycloneDX", "specVersion": "1.6"}), LIMIT)
    assert result.components == ()
    assert result.skipped_total == 0
