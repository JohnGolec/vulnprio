"""SPDX 2.x JSON parser: ``packages[]`` with name, versionInfo and a purl external ref."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from vulnprio.parsers.common import (
    Collector,
    InputError,
    InputFormat,
    ParseResult,
    printable,
    validate_document,
)


class _ExternalRef(BaseModel):
    model_config = ConfigDict(extra="ignore")

    referenceType: str | None = None
    referenceLocator: str | None = None


class _Package(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str | None = None
    versionInfo: str | None = None
    externalRefs: list[_ExternalRef] = Field(default_factory=list)


class _Document(BaseModel):
    model_config = ConfigDict(extra="ignore")

    spdxVersion: str
    packages: list[_Package] = Field(default_factory=list)


def parse(data: object) -> ParseResult:
    doc = validate_document(_Document, data, "SPDX document")
    if not doc.spdxVersion.startswith("SPDX-2."):
        raise InputError(
            f"Unsupported SPDX version {printable(doc.spdxVersion, 20)}; expected SPDX-2.x JSON."
        )
    collector = Collector()
    for package in doc.packages:
        purl = next(
            (
                ref.referenceLocator
                for ref in package.externalRefs
                if (ref.referenceType or "").lower() == "purl" and ref.referenceLocator
            ),
            None,
        )
        collector.add_purl(purl, version=package.versionInfo)
    return collector.result(InputFormat.SPDX)
