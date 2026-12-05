"""Deterministic tiering and ranking. Pure functions: no I/O, no network, no clock.

Tier rules (first match wins; thresholds come from config.toml):

    1  Fix now    in CISA KEV
    2  Fix soon   EPSS probability >= 0.10, or EPSS percentile >= 0.95
    3  Plan       CVSS base score >= 7.0
    4  Monitor    everything else

Within a tier: EPSS probability descending, then CVSS descending, then CVE id. Missing
values sort after present ones, and component and advisory id break any remaining
ties, so the same input always gives the same order.

Fix availability is reported but never changes a tier.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from decimal import ROUND_DOWN, Decimal
from enum import IntEnum, StrEnum

from pydantic import BaseModel, ConfigDict, Field

from vulnprio.config import ScoringConfig
from vulnprio.models import CvssScore, DataState, EnrichedFinding


class Tier(IntEnum):
    FIX_NOW = 1
    FIX_SOON = 2
    PLAN = 3
    MONITOR = 4

    @property
    def label(self) -> str:
        return _TIER_LABELS[self]


_TIER_LABELS = {
    Tier.FIX_NOW: "Fix now",
    Tier.FIX_SOON: "Fix soon",
    Tier.PLAN: "Plan",
    Tier.MONITOR: "Monitor",
}


class Rule(StrEnum):
    """The rule that placed a finding in its tier."""

    KEV = "kev"
    EPSS_PROBABILITY = "epss_probability"
    EPSS_PERCENTILE = "epss_percentile"
    CVSS = "cvss"
    DEFAULT = "default"


class RankedFinding(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    rank: int = Field(ge=1)
    tier: Tier
    rule: Rule
    reason: str  # short, machine-written, e.g. "EPSS 0.34 (97th percentile)"
    caveats: tuple[str, ...] = ()  # missing data that could have changed the tier
    fix_available: bool
    finding: EnrichedFinding


def rank_findings(
    findings: Sequence[EnrichedFinding], config: ScoringConfig
) -> tuple[RankedFinding, ...]:
    """Assign every finding a tier, a rule and a reason, then sort into a total order."""
    classified = [(classify(f, config), f) for f in findings]
    classified.sort(key=lambda item: (item[0][0], *_tie_break(item[1])))
    return tuple(
        RankedFinding(
            rank=position,
            tier=tier,
            rule=rule,
            reason=reason,
            caveats=_caveats(finding, tier),
            fix_available=finding.match.fixed_version is not None,
            finding=finding,
        )
        for position, ((tier, rule, reason), finding) in enumerate(classified, start=1)
    )


def classify(finding: EnrichedFinding, config: ScoringConfig) -> tuple[Tier, Rule, str]:
    """Apply the tier rules in order; the first match wins."""
    if finding.kev is not None:
        ransomware = "known" if finding.kev.ransomware_use else "unknown"
        return (
            Tier.FIX_NOW,
            Rule.KEV,
            f"KEV: added {finding.kev.date_added.isoformat()}, ransomware use {ransomware}",
        )

    epss = finding.epss
    if epss is not None:
        if epss.probability >= config.epss_probability_threshold:
            reason = (
                f"EPSS {format_probability(epss.probability)} "
                f"({format_percentile(epss.percentile)} percentile)"
            )
            return Tier.FIX_SOON, Rule.EPSS_PROBABILITY, reason
        if epss.percentile >= config.epss_percentile_threshold:
            reason = (
                f"EPSS {format_percentile(epss.percentile)} percentile "
                f"(probability {format_probability(epss.probability)})"
            )
            return Tier.FIX_SOON, Rule.EPSS_PERCENTILE, reason

    cvss = finding.cvss
    if cvss is not None and cvss.base_score >= config.cvss_threshold:
        return Tier.PLAN, Rule.CVSS, f"CVSS {_cvss_text(cvss)}"

    parts = []
    if epss is not None:
        parts.append(
            f"EPSS {format_probability(epss.probability)} "
            f"({format_percentile(epss.percentile)} percentile)"
        )
    else:
        parts.append(f"EPSS {finding.epss_state.value}")
    parts.append(f"CVSS {_cvss_text(cvss)}" if cvss is not None else "no CVSS")
    return Tier.MONITOR, Rule.DEFAULT, "Below thresholds: " + ", ".join(parts)


def tier_counts(ranked: Sequence[RankedFinding]) -> dict[Tier, int]:
    """Findings per tier, with every tier present (zero when empty)."""
    counts = Counter(r.tier for r in ranked)
    return {tier: counts.get(tier, 0) for tier in Tier}


def format_probability(value: float) -> str:
    """Truncate rather than round, so a value never displays as meeting a threshold it misses."""
    places = "0.01" if value >= 0.01 else "0.0001"
    return str(Decimal(str(value)).quantize(Decimal(places), rounding=ROUND_DOWN))


def format_percentile(value: float) -> str:
    """0.97 -> '97th'; from 0.99 up, one decimal is kept (0.993 -> '99.3rd', 0.999 -> '99.9th')."""
    pct = Decimal(str(value)) * 100
    if 99 <= pct < 100:
        tenths = pct.quantize(Decimal("0.1"), rounding=ROUND_DOWN)
        if tenths != tenths.to_integral_value():
            return f"{tenths}{_ordinal_suffix(int(str(tenths)[-1]))}"
    whole = int(pct.to_integral_value(rounding=ROUND_DOWN))
    return f"{whole}{'th' if 10 <= whole % 100 <= 20 else _ordinal_suffix(whole % 10)}"


def _ordinal_suffix(last_digit: int) -> str:
    return {1: "st", 2: "nd", 3: "rd"}.get(last_digit, "th")


def _cvss_text(cvss: CvssScore) -> str:
    return f"{cvss.base_score:.1f} ({cvss.severity}, v{cvss.version})"


def _caveats(finding: EnrichedFinding, tier: Tier) -> tuple[str, ...]:
    """Name missing data that a higher tier's rule would have needed."""
    notes = []
    if tier > Tier.FIX_NOW and finding.kev_state is DataState.UNAVAILABLE:
        notes.append("KEV unavailable")
    if tier > Tier.FIX_SOON and finding.epss_state is DataState.UNAVAILABLE:
        notes.append("EPSS unavailable")
    if tier > Tier.FIX_SOON and finding.epss_state is DataState.NO_CVE:
        notes.append("no CVE id, so no EPSS or KEV data")
    if not finding.match.advisory.complete:
        notes.append("advisory details unavailable")
    return tuple(notes)


def _tie_break(finding: EnrichedFinding) -> tuple[object, ...]:
    epss = finding.epss
    cvss = finding.cvss
    advisory = finding.match.advisory
    return (
        (0, -epss.probability) if epss is not None else (1, 0.0),
        (0, -cvss.base_score) if cvss is not None else (1, 0.0),
        (0, advisory.cve_id) if advisory.cve_id else (1, ""),
        finding.match.component.key,
        advisory.id,
    )
