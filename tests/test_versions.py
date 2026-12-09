from __future__ import annotations

from typing import Any

import pytest

from vulnprio.models import Ecosystem
from vulnprio.sources.versions import is_prerelease, version_key


def _ordered(ecosystem: Ecosystem, versions: list[str]) -> None:
    keys: list[Any] = [version_key(ecosystem, v) for v in versions]
    assert None not in keys
    for low, high, a, b in zip(keys, keys[1:], versions, versions[1:], strict=False):
        assert low < high, f"{a} should sort before {b}"


def test_pypi_pep440_order() -> None:
    _ordered(
        Ecosystem.PYPI,
        ["0", "1.0.dev1", "1.0a1", "1.0rc1", "1.0", "1.0.post1", "1.0.1", "1.10", "1!0.1"],
    )


def test_semver_order_npm() -> None:
    _ordered(
        Ecosystem.NPM,
        ["0", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta.2",
         "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.10.0"],
    )  # fmt: skip


def test_go_leading_v_is_ignored() -> None:
    assert version_key(Ecosystem.GO, "v0.3.6") == version_key(Ecosystem.GO, "0.3.6")
    _ordered(Ecosystem.GO, ["v0.0.0-20210101000000-abcdef123456", "v0.3.6", "0.3.7", "v0.39.0"])


def test_maven_order() -> None:
    _ordered(
        Ecosystem.MAVEN,
        ["0", "2.0-alpha1", "2.0-beta7", "2.0-beta9", "2.0-rc1", "2.0", "2.0-sp1", "2.0.1",
         "2.3.1", "2.4", "2.12.2", "2.14.1", "2.15.0"],
    )  # fmt: skip


@pytest.mark.parametrize(
    ("a", "b"), [("1.0", "1"), ("1.0.0", "1"), ("1-ga", "1"), ("2.4.0", "2.4")]
)
def test_maven_equivalent_spellings(a: str, b: str) -> None:
    assert version_key(Ecosystem.MAVEN, a) == version_key(Ecosystem.MAVEN, b)


@pytest.mark.parametrize(
    ("ecosystem", "version"),
    [
        (Ecosystem.PYPI, "not a version"),
        (Ecosystem.NPM, "1.2"),
        (Ecosystem.GO, "abc"),
        (Ecosystem.MAVEN, "1.0 beta"),
        (Ecosystem.NPM, "74ea7cf7a6a27a4eeb2ae24e162bcc942a6706d5"),
    ],
)
def test_unparseable_versions_return_none(ecosystem: Ecosystem, version: str) -> None:
    assert version_key(ecosystem, version) is None


@pytest.mark.parametrize(
    ("ecosystem", "version", "expected"),
    [
        (Ecosystem.PYPI, "1.10.1.rc0", True),
        (Ecosystem.PYPI, "1.11.0.dev3", True),
        (Ecosystem.PYPI, "1.10.1", False),
        (Ecosystem.PYPI, "1.10.1.post1", False),
        (Ecosystem.NPM, "2.0.0-rc.1", True),
        (Ecosystem.NPM, "2.0.0", False),
        (Ecosystem.NPM, "2.0.0+build.5", False),
        (Ecosystem.GO, "v0.0.0-20230101000000-abcdef123456", True),
        (Ecosystem.GO, "v0.3.7", False),
        (Ecosystem.MAVEN, "2.0-beta9", True),
        (Ecosystem.MAVEN, "1.0-SNAPSHOT", True),
        (Ecosystem.MAVEN, "2.15.0", False),
        (Ecosystem.MAVEN, "31.1-jre", False),
        (Ecosystem.MAVEN, "1.0-sp1", False),
        (Ecosystem.PYPI, "not a version", False),
    ],
)
def test_is_prerelease(ecosystem: Ecosystem, version: str, expected: bool) -> None:
    assert is_prerelease(ecosystem, version) is expected
