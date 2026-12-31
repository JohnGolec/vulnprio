"""The interface between the graph and a language model.

The graph sees the model only through ``AgentModel``: ``plan`` picks the next tool call
or finishes, ``assess`` returns the assessment as raw JSON for validation. The real
implementations are ``claude.ClaudeAgentModel`` and ``ollama.OllamaAgentModel`` (built by
``factory.open_agent_model``); tests use a scripted fake. Keeping LangChain types out of
this interface keeps the graph testable offline.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol


@dataclass(frozen=True)
class Turn:
    """One completed research step: the tool call and what it returned."""

    call_id: str
    tool: str
    args: dict[str, Any]
    result: str  # the tool's content, wrapped when it holds third-party text


@dataclass(frozen=True)
class ToolRequest:
    call_id: str
    name: str
    args: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Finish:
    """The model has enough evidence and wants to assess."""


PlanDecision = ToolRequest | Finish


@dataclass(frozen=True)
class AgentView:
    """Everything the model is shown for one call."""

    finding: dict[str, Any]  # structured data from the scanner's own records
    transcript: tuple[Turn, ...]
    max_steps: int
    citable_urls: tuple[str, ...] = ()  # URLs fetched in this run (for assess)
    problem: str = ""  # why the previous assessment was rejected (for the retry)


class AgentModelError(Exception):
    """The model could not be used. The message is safe to log: no key, no prompt."""


class OutputErrorKind(StrEnum):
    TOOL_CALL_UNPARSABLE = "tool_call_unparsable"  # the server could not parse a tool call
    TOOL_CALL_ARGUMENTS = "tool_call_arguments"  # arguments that are not a JSON object
    TOOL_CALL_NAME = "tool_call_name"  # a tool call without a name
    OUTPUT_LIMIT = "output_limit"
    EMPTY_REPLY = "empty_reply"
    REQUEST_TIMEOUT = "request_timeout"  # no reply within the per-call timeout


# Output errors that are invalid tool calls (the eval counts them with refused calls).
INVALID_TOOL_CALL_KINDS = frozenset(
    {
        OutputErrorKind.TOOL_CALL_UNPARSABLE,
        OutputErrorKind.TOOL_CALL_ARGUMENTS,
        OutputErrorKind.TOOL_CALL_NAME,
    }
)


class AgentOutputError(AgentModelError):
    """The model's own output was unusable: a tool call the server could not parse, the
    output limit reached, an empty reply, or no reply within the per-call timeout. This is a
    result of the model, not a setup problem. The message is safe to log: it never quotes the
    output."""

    def __init__(self, message: str, kind: OutputErrorKind) -> None:
        super().__init__(message)
        self.kind = kind


@dataclass(frozen=True)
class Usage:
    """Token counts for one model call, as the API reported them."""

    input_tokens: int
    output_tokens: int


class AgentModel(Protocol):
    model: str

    async def plan(self, view: AgentView) -> PlanDecision: ...

    async def assess(self, view: AgentView) -> str: ...


class ClosableAgentModel(AgentModel, Protocol):
    """A real model: it holds an HTTP client that must be closed.

    Real models also set ``last_usage`` (Usage or None) before each call returns or raises,
    for the eval, which reads it right after the call, before any other await.
    """

    async def aclose(self) -> None: ...
