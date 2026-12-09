"""Version ordering per ecosystem, used to find which OSV range holds the installed version.

- PyPI: PEP 440 via ``packaging``.
- npm and Go: SemVer 2.0.0 (Go's leading "v" is stripped; pseudo-versions are prereleases).
- Maven: a simplified version of Maven's ComparableVersion ordering.

``version_key`` returns None for a version it cannot parse, and callers must then
avoid guessing.
"""

from __future__ import annotations

import re
from typing import Any

from packaging.version import InvalidVersion, Version

from vulnprio.models import Ecosystem

_SEMVER = re.compile(
    r"^v?(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\.(?P<patch>0|[1-9]\d*)"
    r"(?:-(?P<pre>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)

# Maven qualifier order: alpha < beta < milestone < rc < snapshot < release < sp < others.
_MAVEN_QUALIFIERS = {
    "alpha": 0,
    "a": 0,
    "beta": 1,
    "b": 1,
    "milestone": 2,
    "m": 2,
    "rc": 3,
    "cr": 3,
    "snapshot": 4,
    "": 5,
    "ga": 5,
    "final": 5,
    "release": 5,
    "sp": 6,
}
_MAVEN_RELEASE = 5
_MAVEN_UNKNOWN = 7
_MAVEN_TOKEN = re.compile(r"\d+|[a-z]+")


def version_key(ecosystem: Ecosystem, version: str) -> Any | None:
    """A sortable key for ``version``, or None if it cannot be parsed.

    Keys are only comparable with keys from the same ecosystem.
    """
    if version == "0":  # OSV's "introduced: 0" means "since the first version"
        return _ZERO
    if ecosystem is Ecosystem.PYPI:
        try:
            return (1, Version(version))
        except InvalidVersion:
            return None
    if ecosystem in (Ecosystem.NPM, Ecosystem.GO):
        return _semver_key(version)
    return _maven_key(version)


# Every real key starts with 1, so this sorts before all of them.
_ZERO = (0,)


def _semver_key(version: str) -> Any | None:
    match = _SEMVER.match(version.strip())
    if match is None:
        return None
    release = (int(match["major"]), int(match["minor"]), int(match["patch"]))
    pre = match["pre"]
    if pre is None:
        return (1, release, 1, ())
    identifiers = tuple(
        (0, int(part), "") if part.isdigit() else (1, 0, part) for part in pre.split(".")
    )
    return (1, release, 0, identifiers)  # a prerelease sorts before its release


def _maven_key(version: str) -> Any | None:
    text = version.strip().lower()
    if not text or not re.fullmatch(r"[0-9a-z.+_-]+", text):
        return None
    items: list[tuple[int, int, str]] = []
    for token in _MAVEN_TOKEN.findall(text):
        if token.isdigit():
            items.append((1, int(token), ""))
        else:
            _trim_release(items)  # 2.0-beta9 == 2-beta9: zeros before a qualifier drop out
            items.append((0, _MAVEN_QUALIFIERS.get(token, _MAVEN_UNKNOWN), token))
    # Trailing zeros and release qualifiers do not change the version: 1.0.0 == 1 == 1-ga.
    _trim_release(items)
    # A terminator equal to "release" makes 1-alpha < 1 < 1-sp < 1.1 compare correctly.
    items.append((0, _MAVEN_RELEASE, ""))
    return (1, tuple(items))


def _trim_release(items: list[tuple[int, int, str]]) -> None:
    while items and (items[-1] == (1, 0, "") or items[-1][:2] == (0, _MAVEN_RELEASE)):
        items.pop()


def is_prerelease(ecosystem: Ecosystem, version: str) -> bool:
    """True for alpha, beta, release-candidate, dev and snapshot versions.

    Go pseudo-versions count as prereleases. An unparseable version is not called one.
    """
    if ecosystem is Ecosystem.PYPI:
        try:
            return Version(version).is_prerelease
        except InvalidVersion:
            return False
    if ecosystem in (Ecosystem.NPM, Ecosystem.GO):
        match = _SEMVER.match(version.strip())
        return bool(match and match["pre"])
    key = _maven_key(version)
    if key is None:
        return False
    return any(kind == 0 and rank < _MAVEN_RELEASE for kind, rank, _ in key[1])
