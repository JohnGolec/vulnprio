from __future__ import annotations

import pytest

from tests.osv_helpers import load_vuln
from vulnprio.models import Severity
from vulnprio.sources.cvss import best_score, score_vector

LOG4SHELL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:H"  # as OSV publishes it
V4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"


def test_v31_base_score_ignores_temporal_metrics() -> None:
    score = score_vector("CVSS_V3", LOG4SHELL)
    assert score is not None
    assert (score.version, score.base_score, score.severity) == ("3.1", 10.0, "Critical")


def test_v30_label() -> None:
    score = score_vector("CVSS_V3", "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N")
    assert score is not None
    assert score.version == "3.0"
    assert score.base_score == 6.5


def test_v4() -> None:
    score = score_vector("CVSS_V4", V4)
    assert score is not None
    assert (score.version, score.base_score, score.severity) == ("4.0", 5.1, "Medium")


def test_v2_uses_nvd_bands() -> None:
    score = score_vector("CVSS_V2", "AV:N/AC:L/Au:N/C:P/I:P/A:P")
    assert score is not None
    assert (score.version, score.base_score, score.severity) == ("2.0", 7.5, "High")


@pytest.mark.parametrize(
    ("kind", "vector"),
    [
        ("CVSS_V3", "garbage"),
        ("CVSS_V3", "CVSS:3.1/AV:N"),
        ("CVSS_V4", "CVSS:4.0/AV:N"),
        ("CVSS_V3", ""),
        ("CVSS_V3", "CVSS:3.1/" + "AV:N/" * 100),
        ("Ubuntu", "high"),
    ],
)
def test_malformed_or_unsupported_vectors_return_none(kind: str, vector: str) -> None:
    assert score_vector(kind, vector) is None


def test_prefers_v3_over_v4() -> None:
    # GHSA-xxjr-mmjv-4gpg (lodash) publishes both.
    record = load_vuln("GHSA-xxjr-mmjv-4gpg")
    severities = [Severity(type=s["type"], score=s["score"]) for s in record["severity"]]
    assert {s.type for s in severities} == {"CVSS_V3", "CVSS_V4"}
    score = best_score(severities)
    assert score is not None
    assert score.version.startswith("3.")


def test_falls_through_malformed_to_next_version() -> None:
    score = best_score(
        [Severity(type="CVSS_V3", score="broken"), Severity(type="CVSS_V4", score=V4)]
    )
    assert score is not None
    assert score.version == "4.0"


def test_no_vectors_gives_none() -> None:
    assert best_score([]) is None
    assert best_score([Severity(type="Ubuntu", score="medium")]) is None
