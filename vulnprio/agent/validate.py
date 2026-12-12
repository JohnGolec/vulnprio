"""Validate the model's assessment before it can reach a report."""

from __future__ import annotations

from pydantic import ValidationError

from vulnprio.parsers.common import printable

from .models import ExploitAssessment


def parse_assessment(raw: str | None, key: str) -> tuple[ExploitAssessment | None, str]:
    """Schema-validate a raw reply. Returns (assessment, "") or (None, problem)."""
    if not raw:
        return None, "empty response"
    try:
        assessment = ExploitAssessment.model_validate_json(raw)
    except ValidationError as exc:
        if any(e["type"] == "json_invalid" for e in exc.errors()):
            return None, "invalid JSON"
        return None, "JSON does not match the schema"
    if assessment.cve_id != key:
        return None, f"cve_id {printable(assessment.cve_id, 64)} does not match the finding"
    return assessment, ""
