"""package-lock.json parser.

lockfileVersion 2 and 3 list every installed package under ``packages``, keyed by
its ``node_modules/...`` path. Version 1 has only the nested ``dependencies`` tree,
which is used as a fallback.
"""

from __future__ import annotations

import re

from pydantic import BaseModel, ConfigDict, Field

from vulnprio.parsers.common import Collector, InputFormat, ParseResult, validate_document

SKIP_LINK = "workspace link"
SKIP_LOCAL = "local package"
SKIP_NON_REGISTRY = "non-registry version"

# Registry versions are semver; git, file: and URL specs are not.
_REGISTRY_VERSION = re.compile(r"^\d+\.\d+\.\d+")


class _PackageEntry(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str | None = None
    version: str | None = None
    link: bool = False


class _V1Dependency(BaseModel):
    model_config = ConfigDict(extra="ignore")

    version: str | None = None
    dependencies: dict[str, _V1Dependency] = Field(default_factory=dict)


class _Lockfile(BaseModel):
    model_config = ConfigDict(extra="ignore")

    lockfileVersion: int
    packages: dict[str, _PackageEntry] | None = None
    dependencies: dict[str, _V1Dependency] | None = None


def parse(data: object) -> ParseResult:
    lock = validate_document(_Lockfile, data, "package-lock.json")
    collector = Collector()
    if lock.packages is not None:
        for path, entry in lock.packages.items():
            if path == "":
                continue  # the project itself
            if entry.link:
                collector.skip(SKIP_LINK)
                continue
            if "node_modules/" not in path:
                collector.skip(SKIP_LOCAL)  # a workspace package's own directory
                continue
            name = entry.name or path.rsplit("node_modules/", 1)[1]
            _add(collector, name, entry.version)
    elif lock.dependencies is not None:
        stack = list(lock.dependencies.items())
        while stack:
            name, dep = stack.pop()
            _add(collector, name, dep.version)
            stack.extend(dep.dependencies.items())
    return collector.result(InputFormat.NPM_LOCK)


def _add(collector: Collector, name: str, version: str | None) -> None:
    if version and version.startswith("npm:"):  # alias: "npm:real-name@1.2.3"
        real_name, sep, real_version = version[4:].rpartition("@")
        if sep and real_name:
            name, version = real_name, real_version
    if version and not _REGISTRY_VERSION.match(version):
        collector.skip(SKIP_NON_REGISTRY)
        return
    namespace: str | None = None
    if name.startswith("@") and "/" in name:
        namespace, name = name.split("/", 1)
    collector.add_package("npm", namespace, name, version)
