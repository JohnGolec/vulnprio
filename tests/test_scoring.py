"""Tier rules, reasons, tie-breaking and configurable thresholds."""

from __future__ import annotations

import itertools
import random
from datetime import date
from pathlib import Path

import pytest

from tests.test_enrich import _pipeline
from vulnprio.config import ScoringConfig, load_config
from vulnprio.models import (
    Advisory,
    Component,
    CvssScore,
    DataState,
    Ecosystem,
    EnrichedFinding,
    EpssScore,
    KevEntry,
    VulnMatch,
)
from vulnprio.scoring import (
    RankedFinding,
    Rule,
    Tier,
    format_percentile,
    format_probability,
    rank_findings,
    tier_counts,
)

DEFAULTS = ScoringConfig()


def finding(
    cve: str | None = "CVE-2026-0001",
    *,
    epss: float | None = None,
    percentile: float = 0.5,
    cvss: float | None = None,
    kev: date | None = None,
    ransomware: bool = False,
    fixed: str | None = "2.0.0",
    package: str = "pkg",
    epss_state: DataState | None = None,
    kev_state: DataState | None = None,
    complete: bool = True,
) -> EnrichedFinding:
    component = Component(
        name=package, version="1.0.0", ecosystem=Ecosystem.NPM, purl=f"pkg:npm/{package}@1.0.0"
    )
    advisory = Advisory(id=f"GHSA-{cve or 'none'}", cve_id=cve, complete=complete)
    default_state = DataState.NO_CVE if cve is None else DataState.NOT_FOUND
    return EnrichedFinding(
        match=VulnMatch(component=component, advisory=advisory, fixed_version=fixed),
        epss=(
            EpssScore(
                cve_id=cve or "", probability=epss, percentile=percentile, score_date="2026-12-04"
            )
            if epss is not None
            else None
        ),
        epss_state=epss_state or (DataState.PRESENT if epss is not None else default_state),
        kev=(
            KevEntry(cve_id=cve or "", date_added=kev, ransomware_use=ransomware)
            if kev is not None
            else None
        ),
        kev_state=kev_state or (DataState.PRESENT if kev is not None else default_state),
        cvss=(
            CvssScore(version="3.1", vector="CVSS:3.1/...", base_score=cvss, severity="High")
            if cvss is not None
            else None
        ),
    )


def rank_one(f: EnrichedFinding, config: ScoringConfig = DEFAULTS) -> RankedFinding:
    (ranked,) = rank_findings([f], config)
    return ranked


# --- One test per tier rule ----------------------------------------------------------------


def test_tier1_kev_wins_regardless_of_other_scores() -> None:
    ranked = rank_one(finding(kev=date(2025, 3, 11), ransomware=True, epss=0.001, cvss=2.0))
    assert (ranked.tier, ranked.rule) == (Tier.FIX_NOW, Rule.KEV)
    assert ranked.reason == "KEV: added 2025-03-11, ransomware use known"


def test_tier1_reason_when_ransomware_use_unknown() -> None:
    ranked = rank_one(finding(kev=date(2025, 3, 11)))
    assert ranked.reason == "KEV: added 2025-03-11, ransomware use unknown"


def test_tier2_epss_probability() -> None:
    ranked = rank_one(finding(epss=0.34, percentile=0.97, cvss=9.8))
    assert (ranked.tier, ranked.rule) == (Tier.FIX_SOON, Rule.EPSS_PROBABILITY)
    assert ranked.reason == "EPSS 0.34 (97th percentile)"


def test_tier2_epss_percentile() -> None:
    ranked = rank_one(finding(epss=0.07, percentile=0.96))
    assert (ranked.tier, ranked.rule) == (Tier.FIX_SOON, Rule.EPSS_PERCENTILE)
    assert ranked.reason == "EPSS 96th percentile (probability 0.07)"


def test_tier3_cvss() -> None:
    ranked = rank_one(finding(epss=0.01, percentile=0.6, cvss=9.8))
    assert (ranked.tier, ranked.rule) == (Tier.PLAN, Rule.CVSS)
    assert ranked.reason == "CVSS 9.8 (High, v3.1)"


def test_tier4_monitor() -> None:
    ranked = rank_one(finding(epss=0.004, percentile=0.42, cvss=5.3))
    assert (ranked.tier, ranked.rule) == (Tier.MONITOR, Rule.DEFAULT)
    assert ranked.reason == "Below thresholds: EPSS 0.0040 (42nd percentile), CVSS 5.3 (High, v3.1)"


def test_tier4_with_no_data_says_so() -> None:
    ranked = rank_one(finding(cve=None))
    assert ranked.tier is Tier.MONITOR
    assert ranked.reason == "Below thresholds: EPSS no CVE, no CVSS"
    assert ranked.caveats == ("no CVE id, so no EPSS or KEV data",)


# --- Boundaries: thresholds are inclusive ---------------------------------------------------


@pytest.mark.parametrize(
    ("kwargs", "tier"),
    [
        ({"epss": 0.10, "percentile": 0.5}, Tier.FIX_SOON),
        ({"epss": 0.0999, "percentile": 0.5}, Tier.MONITOR),
        ({"epss": 0.01, "percentile": 0.95}, Tier.FIX_SOON),
        ({"epss": 0.01, "percentile": 0.9499}, Tier.MONITOR),
        ({"cvss": 7.0}, Tier.PLAN),
        ({"cvss": 6.9}, Tier.MONITOR),
    ],
)
def test_thresholds_are_inclusive(kwargs: dict[str, float], tier: Tier) -> None:
    assert rank_one(finding(**kwargs)).tier is tier  # type: ignore[arg-type]


def test_displayed_values_never_round_up_past_a_threshold() -> None:
    assert format_probability(0.0999) == "0.09"
    assert format_percentile(0.9499) == "94th"
    assert format_probability(0.10) == "0.10"
    assert format_percentile(0.999) == "99.9th"
    assert format_percentile(0.21) == "21st"
    assert format_percentile(0.12) == "12th"
    assert [format_percentile(v) for v in (0.991, 0.992, 0.993, 0.994, 0.99)] == [
        "99.1st",
        "99.2nd",
        "99.3rd",
        "99.4th",
        "99th",
    ]


# --- Fix availability ----------------------------------------------------------------------


def test_fix_availability_is_flagged_but_never_changes_tier() -> None:
    with_fix = rank_one(finding(cvss=8.0, fixed="2.0.0"))
    without = rank_one(finding(cvss=8.0, fixed=None))
    assert with_fix.tier is without.tier is Tier.PLAN
    assert with_fix.fix_available is True
    assert without.fix_available is False


# --- Missing data is called out --------------------------------------------------------------


def test_caveats_name_unavailable_sources() -> None:
    ranked = rank_one(
        finding(cvss=8.0, epss_state=DataState.UNAVAILABLE, kev_state=DataState.UNAVAILABLE)
    )
    assert ranked.tier is Tier.PLAN
    assert ranked.caveats == ("KEV unavailable", "EPSS unavailable")
    assert ranked.reason == "CVSS 8.0 (High, v3.1)"


def test_no_epss_caveat_once_already_in_tier2() -> None:
    ranked = rank_one(finding(epss=0.5, kev_state=DataState.UNAVAILABLE))
    assert ranked.caveats == ("KEV unavailable",)


def test_incomplete_advisory_caveat() -> None:
    assert "advisory details unavailable" in rank_one(finding(complete=False)).caveats


# --- Ordering ------------------------------------------------------------------------------


def _order(ranked: tuple[RankedFinding, ...]) -> list[str]:
    return [r.finding.match.advisory.id for r in ranked]


def test_tier_order_then_epss_then_cvss_then_cve() -> None:
    findings = [
        finding("CVE-2026-0009", cvss=9.0),  # tier 3
        finding("CVE-2026-0008", epss=0.2, cvss=5.0),  # tier 2, same EPSS as 0007
        finding("CVE-2026-0007", epss=0.2, cvss=8.0),  # tier 2, higher CVSS wins
        finding("CVE-2026-0006", epss=0.9),  # tier 2, highest EPSS
        finding("CVE-2026-0005", kev=date(2024, 1, 1), epss=0.01),  # tier 1, low EPSS
        finding("CVE-2026-0004", kev=date(2024, 1, 1), epss=0.5),  # tier 1, higher EPSS
        finding("CVE-2026-0003", epss=0.2, cvss=8.0),  # ties with 0007: CVE id decides
        finding("CVE-2026-0002", cvss=9.0, epss=0.001),  # tier 3: has EPSS, sorts before 0009
        finding("CVE-2026-0001"),  # tier 4
        finding(None),  # tier 4, no CVE: after the CVE one
    ]
    ranked = rank_findings(findings, DEFAULTS)
    assert _order(ranked) == [
        "GHSA-CVE-2026-0004",
        "GHSA-CVE-2026-0005",
        "GHSA-CVE-2026-0006",
        "GHSA-CVE-2026-0003",
        "GHSA-CVE-2026-0007",
        "GHSA-CVE-2026-0008",
        "GHSA-CVE-2026-0002",
        "GHSA-CVE-2026-0009",
        "GHSA-CVE-2026-0001",
        "GHSA-none",
    ]
    assert [r.rank for r in ranked] == list(range(1, 11))
    assert [int(r.tier) for r in ranked] == [1, 1, 2, 2, 2, 2, 3, 3, 4, 4]


def test_same_cve_in_two_packages_ordered_by_component() -> None:
    a = finding("CVE-2026-0001", cvss=8.0, package="beta")
    b = finding("CVE-2026-0001", cvss=8.0, package="alpha")
    ranked = rank_findings([a, b], DEFAULTS)
    assert [r.finding.match.component.name for r in ranked] == ["alpha", "beta"]


def test_order_is_independent_of_input_order() -> None:
    findings = [
        finding("CVE-2026-0001", epss=0.2, cvss=8.0),
        finding("CVE-2026-0002", epss=0.2, cvss=8.0),
        finding("CVE-2026-0003", epss=0.2, cvss=8.0, package="other"),
        finding("CVE-2026-0004", kev=date(2024, 1, 1)),
        finding(None, cvss=8.0),
        finding("CVE-2026-0005"),
    ]
    expected = rank_findings(findings, DEFAULTS)
    for permutation in itertools.permutations(findings):
        assert rank_findings(list(permutation), DEFAULTS) == expected


def test_large_shuffled_input_is_stable() -> None:
    rng = random.Random(42)  # noqa: S311 - test data, not security
    findings = [
        finding(
            f"CVE-2026-{i:04d}",
            epss=rng.choice([None, 0.001, 0.05, 0.2, 0.2, 0.9]),
            percentile=rng.choice([0.3, 0.96]),
            cvss=rng.choice([None, 5.0, 7.0, 9.8]),
            kev=rng.choice([None, None, None, date(2024, 5, 1)]),
        )
        for i in range(200)
    ]
    expected = rank_findings(findings, DEFAULTS)
    for _ in range(5):
        rng.shuffle(findings)
        assert rank_findings(findings, DEFAULTS) == expected


# --- Custom thresholds ---------------------------------------------------------------------


def test_custom_thresholds_change_tiers() -> None:
    f = finding(epss=0.2, percentile=0.9, cvss=8.0)
    assert rank_one(f).tier is Tier.FIX_SOON
    strict = ScoringConfig(
        epss_probability_threshold=0.5, epss_percentile_threshold=0.99, cvss_threshold=9.0
    )
    assert rank_one(f, strict).tier is Tier.MONITOR
    relaxed = ScoringConfig(cvss_threshold=8.0, epss_probability_threshold=0.3)
    assert rank_one(f, relaxed).tier is Tier.PLAN


def test_thresholds_loaded_from_config_file(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text("[scoring]\nepss_probability_threshold = 0.5\ncvss_threshold = 5.0\n")
    config = load_config(path).scoring
    ranked = rank_one(finding(epss=0.2, percentile=0.5, cvss=6.0), config)
    assert (ranked.tier, ranked.rule) == (Tier.PLAN, Rule.CVSS)


def test_tier_counts_include_empty_tiers() -> None:
    ranked = rank_findings([finding(kev=date(2024, 1, 1)), finding()], DEFAULTS)
    assert tier_counts(ranked) == {
        Tier.FIX_NOW: 1,
        Tier.FIX_SOON: 0,
        Tier.PLAN: 0,
        Tier.MONITOR: 1,
    }
    assert [t.label for t in Tier] == ["Fix now", "Fix soon", "Plan", "Monitor"]


# --- Real recorded data --------------------------------------------------------------------


def test_recorded_pipeline_ranking(tmp_path: Path) -> None:
    ranked = rank_findings(_pipeline(tmp_path).findings, DEFAULTS)
    top = [(int(r.tier), r.finding.match.advisory.cve_id, r.rule.value) for r in ranked[:6]]
    assert top == [
        (1, "CVE-2021-44228", "kev"),  # Log4Shell
        (1, "CVE-2021-45046", "kev"),
        (2, "CVE-2021-45105", "epss_probability"),
        (2, "CVE-2021-44832", "epss_probability"),
        (2, "CVE-2021-23337", "epss_probability"),  # lodash, EPSS 0.20
        (3, "CVE-2026-4800", "cvss"),  # EPSS 0.031 sorts before the other CVSS 7.5s
    ]
    assert ranked[0].reason == "KEV: added 2021-12-10, ransomware use known"
    assert tier_counts(ranked) == {
        Tier.FIX_NOW: 2,
        Tier.FIX_SOON: 3,
        Tier.PLAN: 3,
        Tier.MONITOR: 12,
    }
    # Just under both EPSS thresholds (0.074, 94.6th percentile) and CVSS 5.3: Monitor.
    lodash_redos = next(r for r in ranked if r.finding.match.advisory.cve_id == "CVE-2020-28500")
    assert lodash_redos.tier is Tier.MONITOR
