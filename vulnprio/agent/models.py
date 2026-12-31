"""The agent's output: one exploit assessment per finding, plus run statistics.

These models are plain pydantic (no LangGraph import), so the report can use them without
the "agent" extra installed.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class ExploitMaturity(StrEnum):
    WEAPONIZED = "weaponized"  # exploited in the wild (KEV) or a working exploit is public
    POC_PUBLIC = "poc_public"  # public proof-of-concept, no evidence of use in the wild
    NONE_FOUND = "none_found"  # researched; no public exploit evidence found
    UNKNOWN = "unknown"  # not enough evidence, or the agent failed


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class AgentSource(StrEnum):
    AGENT = "agent"  # the agent's assessment passed validation
    FALLBACK = "fallback"  # the agent failed; the label is "unknown" and ``note`` says why


class FallbackCause(StrEnum):
    """Why a finding fell back to "unknown" (for the eval; the report shows ``note``)."""

    TIMEOUT = "timeout"  # the per-finding time limit
    STEP_LIMIT = "step_limit"
    BAD_OUTPUT = "bad_output"  # the model's own output was unusable (AgentOutputError)
    REJECTED_TWICE = "rejected_twice"  # the assessment failed validation twice
    MODEL_ERROR = "model_error"  # the model could not be used (a setup problem)
    AGENT_ERROR = "agent_error"  # a bug or an unexpected error


class Evidence(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    url: str = Field(min_length=1, max_length=2048)
    summary: str = Field(min_length=1, max_length=300)


class ExploitAssessment(BaseModel):
    """The structured result the model must return (validated before use)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    cve_id: str = Field(min_length=1, max_length=64)
    exploit_maturity: ExploitMaturity
    evidence: list[Evidence] = Field(default_factory=list, max_length=10)
    confidence: Confidence


class IssueKind(StrEnum):
    SCHEMA = "schema"  # not valid JSON, wrong shape, or the wrong id
    EVIDENCE = "evidence"  # cites a URL this run did not fetch
    CONSISTENCY = "consistency"  # the label contradicts the evidence or the KEV data


class ValidationIssue(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: IssueKind
    message: str


class AgentResult(BaseModel):
    """One finding's research outcome, as the report shows it."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    advisory_id: str
    assessment: ExploitAssessment
    source: AgentSource
    note: str = ""  # why the fallback was used, e.g. "timed out after 60s"
    steps: int = Field(default=0, ge=0)  # tool calls made
    # Assessments rejected along the way (the retry may still have passed).
    issues: tuple[ValidationIssue, ...] = ()
    cause: FallbackCause | None = None  # set when source is FALLBACK


class AgentStats(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    model: str | None = None
    requested: int = Field(default=0, ge=0)
    by_label: dict[str, int] = Field(default_factory=dict)  # exploit_maturity -> count
    failed: int = Field(default=0, ge=0)  # fallbacks to "unknown"


def fallback(
    key: str,
    advisory_id: str,
    note: str,
    steps: int = 0,
    issues: tuple[ValidationIssue, ...] = (),
    cause: FallbackCause = FallbackCause.AGENT_ERROR,
) -> AgentResult:
    return AgentResult(
        advisory_id=advisory_id,
        assessment=ExploitAssessment(
            cve_id=key, exploit_maturity=ExploitMaturity.UNKNOWN, confidence=Confidence.LOW
        ),
        source=AgentSource.FALLBACK,
        note=note,
        steps=steps,
        issues=issues,
        cause=cause,
    )
