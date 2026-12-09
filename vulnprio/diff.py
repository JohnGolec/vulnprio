"""--diff: keep only the vulnerabilities a change introduces.

A finding in the new SBOM is "existing" when the baseline SBOM has the same package
(ecosystem and name) affected by the same vulnerability, matched on the advisory id or any
of its aliases. The installed version does not matter: upgrading a package from one
vulnerable version to another introduces no new risk. Everything else is "new".

Baseline findings with no counterpart in the new SBOM are counted as "resolved".
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from vulnprio.models import VulnMatch

_Key = tuple[str, str, str]  # (ecosystem, package name, advisory id or alias)


@dataclass(frozen=True)
class DiffResult:
    new: tuple[VulnMatch, ...]
    existing: int
    resolved: int


def vuln_keys(match: VulnMatch) -> set[_Key]:
    component = match.component
    advisory = match.advisory
    return {
        (component.ecosystem.value, component.name, vuln_id)
        for vuln_id in (advisory.id, *advisory.aliases)
    }


def split_new(current: Sequence[VulnMatch], baseline: Sequence[VulnMatch]) -> DiffResult:
    baseline_keys = {key for m in baseline for key in vuln_keys(m)}
    current_keys = {key for m in current for key in vuln_keys(m)}
    new = tuple(m for m in current if not vuln_keys(m) & baseline_keys)
    resolved = sum(1 for m in baseline if not vuln_keys(m) & current_keys)
    return DiffResult(new=new, existing=len(current) - len(new), resolved=resolved)
