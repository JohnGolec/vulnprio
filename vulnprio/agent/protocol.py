"""The interface between the graph and a language model.

The graph sees the model only through ``AgentModel``: ``plan`` picks the next tool call
or finishes, ``assess`` returns the assessment as raw JSON for validation. The real
implementations are ``claude.ClaudeAgentModel`` and ``ollama.OllamaAgentModel`` (built by
``factory.open_agent_model``); tests use a scripted fake. Keeping LangChain types out of
this interface keeps the graph testable offline.
"""

from __future__ import annotations

from dataclasses import dataclass, field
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


class AgentOutputError(AgentModelError):
    """The model's own output was unusable: a tool call the server could not parse, the
    output limit reached, an empty reply, or no reply within the per-call timeout. This is a
    result of the model, not a setup problem. The message is safe to log: it never quotes the
    output."""


class AgentModel(Protocol):
    model: str

    async def plan(self, view: AgentView) -> PlanDecision: ...

    async def assess(self, view: AgentView) -> str: ...


class ClosableAgentModel(AgentModel, Protocol):
    """A real model: it holds an HTTP client that must be closed."""

    async def aclose(self) -> None: ...
