"""Deterministic template explanations (used by --no-llm and as the LLM fallback)."""

from __future__ import annotations

from datetime import date

from tests.test_scoring import finding, rank_one
from vulnprio.explain import ExplanationSource, template_explanation, template_explanations
from vulnprio.models import Advisory, Component, Ecosystem, VulnMatch

NOTE = "LLM disabled with --no-llm"


def test_kev_template_matches_spec_style() -> None:
    ranked = rank_one(finding(kev=date(2025, 3, 11), ransomware=False, fixed="2.0.0"))
    e = template_explanation(ranked, NOTE)
    assert e.why_it_matters == (
        "In CISA KEV since 2025-03-11: attackers are exploiting it in the wild."
    )
    assert e.recommended_action == "Upgrade pkg from 1.0.0 to 2.0.0."
    assert e.source is ExplanationSource.TEMPLATE
    assert e.note == NOTE


def test_kev_ransomware_mentioned() -> None:
    e = template_explanation(rank_one(finding(kev=date(2025, 3, 11), ransomware=True)), NOTE)
    assert "including in ransomware campaigns" in e.why_it_matters


def test_epss_template() -> None:
    e = template_explanation(rank_one(finding(epss=0.34, percentile=0.97)), NOTE)
    assert e.why_it_matters == (
        "EPSS estimates a 0.34 probability of exploitation in the next 30 days "
        "(97th percentile of all scored CVEs)."
    )


def test_cvss_template() -> None:
    e = template_explanation(rank_one(finding(epss=0.01, percentile=0.5, cvss=9.8)), NOTE)
    assert e.why_it_matters.startswith("CVSS 9.8 (High): serious if exploited")
    assert "(EPSS 0.01)" in e.why_it_matters


def test_monitor_template() -> None:
    e = template_explanation(rank_one(finding(epss=0.004, percentile=0.42, cvss=5.3)), NOTE)
    assert e.why_it_matters.startswith("Lower priority. Below thresholds: EPSS 0.0040")


def test_no_fix_template() -> None:
    e = template_explanation(rank_one(finding(cvss=8.0, fixed=None)), NOTE)
    assert e.recommended_action.startswith("No fixed version of pkg is available")
    assert "https://osv.dev/vulnerability/" in e.recommended_action


def test_go_fixed_version_gets_v_prefix() -> None:
    component = Component(
        name="golang.org/x/text", version="v0.3.6", ecosystem=Ecosystem.GO, purl="pkg:golang/x"
    )
    base = finding(cvss=7.5)
    match = VulnMatch(
        component=component, advisory=Advisory(id="GO-2021-0113"), fixed_version="0.3.7"
    )
    ranked = rank_one(base.model_copy(update={"match": match}))
    e = template_explanation(ranked, NOTE)
    assert e.recommended_action == "Upgrade golang.org/x/text from v0.3.6 to v0.3.7."


def test_advisory_summary_included_and_bounded() -> None:
    base = finding(cvss=8.0)
    advisory = base.match.advisory.model_copy(update={"summary": "x" * 500})
    match = base.match.model_copy(update={"advisory": advisory})
    e = template_explanation(rank_one(base.model_copy(update={"match": match})), NOTE)
    assert " Advisory: " in e.why_it_matters
    assert len(e.why_it_matters) < 400


def test_stats_count_every_template() -> None:
    ranked = [rank_one(finding(cvss=8.0)), rank_one(finding(epss=0.5))]
    explanations, stats = template_explanations(ranked, NOTE)
    assert len(explanations) == 2
    assert (stats.llm_enabled, stats.requested, stats.validated, stats.fell_back) == (
        False,
        2,
        0,
        2,
    )


def test_prerelease_fix_recommends_the_next_stable_release() -> None:
    e = template_explanation(rank_one(finding(fixed="2.0.0-rc.1")), NOTE)
    assert e.recommended_action == (
        "Upgrade pkg from 1.0.0 to the first stable release after 2.0.0-rc.1; "
        "the fix first shipped in pre-release 2.0.0-rc.1."
    )
