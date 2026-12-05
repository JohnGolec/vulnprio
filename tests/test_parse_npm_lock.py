from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.parser_helpers import LIMIT, parse_fixture, triples
from vulnprio.parsers import InputError, InputFormat, parse_file


def test_lockfile_v3_packages() -> None:
    result = parse_fixture("package-lock-v3.json")
    assert result.input_format is InputFormat.NPM_LOCK
    assert triples(result) == [
        ("npm", "@babel/core", "7.20.0"),
        ("npm", "lodash", "4.17.20"),
        ("npm", "minimist", "1.2.5"),  # aliased install uses the real name
        ("npm", "semver", "6.3.0"),  # nested copy kept: different version
        ("npm", "semver", "7.5.1"),
    ]
    assert result.duplicates == 1  # nested lodash at the same version
    assert result.skipped == {
        "local package": 1,
        "no version": 1,
        "non-registry version": 1,
        "workspace link": 1,
    }


def test_lockfile_v1_dependency_tree() -> None:
    result = parse_fixture("package-lock-v1.json")
    assert triples(result) == [
        ("npm", "@types/node", "18.0.0"),
        ("npm", "express", "4.17.1"),
        ("npm", "lodash", "4.17.21"),  # from "npm:lodash@4.17.21" alias
        ("npm", "qs", "6.11.0"),
        ("npm", "qs", "6.7.0"),  # nested dependency
    ]
    assert result.skipped == {"non-registry version": 1}


def test_malformed_lockfile_rejected(tmp_path: Path) -> None:
    path = tmp_path / "package-lock.json"
    path.write_text(json.dumps({"lockfileVersion": "three", "packages": {}}))
    with pytest.raises(InputError, match=r"Malformed package-lock\.json"):
        parse_file(path, LIMIT)
