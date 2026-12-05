"""Shared parser plumbing: the result model, the component collector and errors.

Every parser feeds raw (purl, version) or (type, namespace, name, version) data into a
``Collector``, which normalizes it into ``Component`` objects, skips unusable entries with
a counted reason, removes duplicates and returns a deterministic ``ParseResult``.
"""

from __future__ import annotations

import re
from collections import Counter
from enum import StrEnum
from typing import TypeVar

from packageurl import PackageURL
from pydantic import BaseModel, ConfigDict, ValidationError

from vulnprio.models import Component, Ecosystem

MAX_NAME_LEN = 512
MAX_VERSION_LEN = 256
MAX_PURL_LEN = 2048
MAX_WARNINGS = 50

# purl type -> OSV ecosystem
PURL_TYPES: dict[str, Ecosystem] = {
    "pypi": Ecosystem.PYPI,
    "npm": Ecosystem.NPM,
    "maven": Ecosystem.MAVEN,
    "golang": Ecosystem.GO,
}

# Placeholders SBOM tools write when the version is unknown.
_MISSING_VERSIONS = {"", "NOASSERTION", "NONE", "UNKNOWN"}

# Names and versions are single tokens: no whitespace or control characters.
_TOKEN = re.compile(r"^[^\s\x00-\x1f\x7f]+$")

# Skip reasons, shown in the report's "skipped" line.
SKIP_NO_PURL = "no package URL"
SKIP_INVALID_PURL = "invalid package URL"
SKIP_NO_VERSION = "no version"
SKIP_INVALID_NAME = "invalid name"
SKIP_INVALID_VERSION = "invalid version"


class InputError(Exception):
    """The input file cannot be used. The message is safe to show to the user."""


class InputFormat(StrEnum):
    CYCLONEDX = "CycloneDX JSON"
    SPDX = "SPDX JSON"
    REQUIREMENTS = "requirements.txt"
    NPM_LOCK = "package-lock.json"


class ParseResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    input_format: InputFormat
    components: tuple[Component, ...]
    skipped: dict[str, int]  # reason -> count, sorted by reason
    duplicates: int
    warnings: tuple[str, ...]

    @property
    def skipped_total(self) -> int:
        return sum(self.skipped.values())


def printable(text: str, limit: int = 120) -> str:
    """Make untrusted text safe for logs and terminals: no control characters, bounded length."""
    cleaned = "".join(ch if ch.isprintable() else "?" for ch in text)
    return cleaned if len(cleaned) <= limit else cleaned[:limit] + "..."


def normalize_pypi_name(name: str) -> str:
    """PEP 503 normalization, which is also what the PyPI purl spec requires."""
    return re.sub(r"[-_.]+", "-", name).lower()


_Model = TypeVar("_Model", bound=BaseModel)


def validate_document(model: type[_Model], data: object, label: str) -> _Model:
    """Validate parsed JSON against a Pydantic model, turning failures into an InputError."""
    try:
        return model.model_validate(data)
    except ValidationError as exc:
        details = "; ".join(
            f"{printable('.'.join(str(p) for p in err['loc']) or '(root)', 80)}: {err['msg']}"
            for err in exc.errors()[:3]
        )
        more = f" (and {exc.error_count() - 3} more)" if exc.error_count() > 3 else ""
        raise InputError(f"Malformed {label}: {details}{more}") from None
    except RecursionError:
        raise InputError(f"Malformed {label}: nested too deeply") from None


class _Skip(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class Collector:
    """Accumulates components from one input file."""

    def __init__(self) -> None:
        self._components: dict[tuple[str, str, str], Component] = {}
        self._skipped: Counter[str] = Counter()
        self._warnings: list[str] = []
        self._dropped_warnings = 0
        self._duplicates = 0

    def skip(self, reason: str) -> None:
        self._skipped[reason] += 1

    def warn(self, message: str) -> None:
        if len(self._warnings) < MAX_WARNINGS:
            self._warnings.append(message)
        else:
            self._dropped_warnings += 1

    def add_purl(self, purl: str | None, version: str | None = None) -> None:
        """Add a component from a purl string. ``version`` is used if the purl has none."""
        if purl is None or not purl.strip():
            self.skip(SKIP_NO_PURL)
            return
        if len(purl) > MAX_PURL_LEN:
            self.skip(SKIP_INVALID_PURL)
            return
        try:
            parsed = PackageURL.from_string(purl.strip())
        except ValueError:
            self.skip(SKIP_INVALID_PURL)
            return
        self.add_package(parsed.type, parsed.namespace, parsed.name, parsed.version or version)

    def add_package(
        self, purl_type: str, namespace: str | None, name: str, version: str | None
    ) -> None:
        """Add a component from its parts. Unusable entries are skipped with a reason."""
        try:
            component = _build_component(purl_type, namespace, name, version)
        except _Skip as skip:
            self.skip(skip.reason)
            return
        if component.key in self._components:
            self._duplicates += 1
        else:
            self._components[component.key] = component

    def result(self, input_format: InputFormat) -> ParseResult:
        warnings = list(self._warnings)
        if self._dropped_warnings:
            warnings.append(f"... and {self._dropped_warnings} more warnings")
        return ParseResult(
            input_format=input_format,
            components=tuple(sorted(self._components.values(), key=lambda c: c.key)),
            skipped=dict(sorted(self._skipped.items())),
            duplicates=self._duplicates,
            warnings=tuple(warnings),
        )


def _build_component(
    purl_type: str, namespace: str | None, name: str, version: str | None
) -> Component:
    purl_type = purl_type.lower()
    ecosystem = PURL_TYPES.get(purl_type)
    if ecosystem is None:
        raise _Skip(f"unsupported ecosystem: {printable(purl_type, 20)}")

    version = (version or "").strip()
    if version.upper() in _MISSING_VERSIONS:
        raise _Skip(SKIP_NO_VERSION)
    if len(version) > MAX_VERSION_LEN or not _TOKEN.match(version):
        raise _Skip(SKIP_INVALID_VERSION)

    name = name.strip()
    namespace = (namespace or "").strip() or None
    if ecosystem is Ecosystem.PYPI:
        name = normalize_pypi_name(name)
        namespace = None
        osv_name = name
    elif ecosystem is Ecosystem.NPM:
        if namespace and not namespace.startswith("@"):
            namespace = "@" + namespace
        osv_name = f"{namespace}/{name}" if namespace else name
    elif ecosystem is Ecosystem.MAVEN:
        if not namespace:
            raise _Skip(SKIP_INVALID_PURL)  # Maven needs a groupId
        osv_name = f"{namespace}:{name}"
    else:  # Go: the module path
        osv_name = f"{namespace}/{name}" if namespace else name

    if not name or len(osv_name) > MAX_NAME_LEN or not _TOKEN.match(osv_name):
        raise _Skip(SKIP_INVALID_NAME)

    # Rebuild the purl from normalized parts so qualifiers (Syft adds ?package-id=...)
    # and spelling differences do not defeat deduplication.
    purl = PackageURL(type=purl_type, namespace=namespace, name=name, version=version).to_string()
    return Component(name=osv_name, version=version, ecosystem=ecosystem, purl=purl)
