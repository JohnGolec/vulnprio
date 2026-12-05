"""CycloneDX JSON parser: ``components[]`` with name, version and purl.

Nested ``components`` are walked too. ``metadata.component`` (the scanned project
itself) is not a dependency and is ignored.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from vulnprio.parsers.common import Collector, InputFormat, ParseResult, validate_document


class _Component(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str | None = None
    version: str | None = None
    purl: str | None = None
    components: list[_Component] = Field(default_factory=list)


class _Bom(BaseModel):
    model_config = ConfigDict(extra="ignore")

    bomFormat: Literal["CycloneDX"]
    components: list[_Component] = Field(default_factory=list)


def parse(data: object) -> ParseResult:
    bom = validate_document(_Bom, data, "CycloneDX SBOM")
    collector = Collector()
    stack = list(bom.components)
    while stack:  # iterative, so deep nesting cannot overflow the call stack
        component = stack.pop()
        collector.add_purl(component.purl, version=component.version)
        stack.extend(component.components)
    return collector.result(InputFormat.CYCLONEDX)
