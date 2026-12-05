"""CVSS base scores, computed locally from the vector strings in OSV records.

When an advisory has several vectors, CVSS 3.x is preferred, then 4.0, then 2.0. The
tier threshold (7.0) is a 3.x convention, and 3.x is still the most widely published
version, so preferring it keeps scores comparable across findings.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence

from cvss import CVSS2, CVSS3, CVSS4, CVSSError

from vulnprio.models import CvssScore, Severity

log = logging.getLogger(__name__)

PREFERENCE = ("CVSS_V3", "CVSS_V4", "CVSS_V2")
MAX_VECTOR_LEN = 300


def best_score(severities: Sequence[Severity]) -> CvssScore | None:
    """The base score of the most preferred vector that parses, or None."""
    ordered = sorted(
        (s for s in severities if s.type in PREFERENCE), key=lambda s: PREFERENCE.index(s.type)
    )
    for severity in ordered:
        score = score_vector(severity.type, severity.score)
        if score is not None:
            return score
    return None


def score_vector(osv_type: str, vector: str) -> CvssScore | None:
    """Score one vector. Malformed vectors (untrusted input) return None."""
    vector = vector.strip()
    if not vector or len(vector) > MAX_VECTOR_LEN:
        return None
    try:
        if osv_type == "CVSS_V3":
            v3 = CVSS3(vector)
            version = "3.1" if vector.startswith("CVSS:3.1/") else "3.0"
            return _make(version, v3.clean_vector(), v3.base_score, v3.severities()[0])
        if osv_type == "CVSS_V4":
            v4 = CVSS4(vector)
            return _make("4.0", v4.clean_vector(), v4.base_score, v4.severity)
        if osv_type == "CVSS_V2":
            v2 = CVSS2(vector)
            return _make("2.0", v2.clean_vector(), v2.base_score, _v2_severity(v2.base_score))
    except (CVSSError, ValueError, KeyError, IndexError, TypeError) as exc:
        log.debug("unparseable %s vector: %s", osv_type, type(exc).__name__)
    return None


def _make(version: str, vector: object, score: object, severity: object) -> CvssScore:
    return CvssScore(
        version=version, vector=str(vector), base_score=float(str(score)), severity=str(severity)
    )


def _v2_severity(score: object) -> str:
    """CVSS 2.0 has no official rating names; use NVD's bands."""
    value = float(str(score))
    if value >= 7.0:
        return "High"
    if value >= 4.0:
        return "Medium"
    return "Low"
