"""The local agent model: an open-weight model served by Ollama.

``plan`` sends the four research tools and returns the first tool call, or Finish when the
reply has none. ``assess`` sends only submit_assessment and returns its arguments as JSON,
or the reply text when there is no tool call; validation then decides. Nothing is repaired
or guessed. An empty reply, or one cut off at the output limit, is unusable output
(AgentOutputError).

The HTTP client, the preflight checks and the privacy rules are shared with the local
explanations, in vulnprio.ollama_client.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any

import httpx

from vulnprio.config import OllamaConfig
from vulnprio.ollama_client import ModelInfo, OllamaClient

from .messages import research_request
from .prompts import ASSESS_SYSTEM, ASSESSMENT_TOOL, PLAN_SYSTEM, assess_instruction, tool_schemas
from .protocol import (
    AgentOutputError,
    AgentView,
    Finish,
    OutputErrorKind,
    PlanDecision,
    ToolRequest,
    Usage,
)


def ollama_tools(tools: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Anthropic tool definitions (name, description, input_schema) in Ollama's format.

    Anthropic-only keys such as ``strict`` are dropped: Ollama has no equivalent, and the
    validation step checks the assessment either way.
    """
    return [
        {
            "type": "function",
            "function": {
                "name": tool["name"],
                "description": tool["description"],
                "parameters": tool["input_schema"],
            },
        }
        for tool in tools
    ]


def to_messages(view: AgentView, system: str) -> list[dict[str, Any]]:
    """The same content and order as claude.to_messages: the finding, then each research
    step as an assistant tool call and its result."""
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": system},
        {"role": "user", "content": research_request(view)},
    ]
    for turn in view.transcript:
        call = {"type": "function", "function": {"name": turn.tool, "arguments": turn.args}}
        messages.append({"role": "assistant", "content": "", "tool_calls": [call]})
        messages.append({"role": "tool", "tool_name": turn.tool, "content": turn.result})
    return messages


class OllamaAgentModel:
    def __init__(
        self,
        model: str,
        config: OllamaConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._client = OllamaClient(model, config, transport=transport)
        self.model = self._client.model
        self._plan_tools = ollama_tools(tool_schemas())
        self._assess_tools = ollama_tools([ASSESSMENT_TOOL])

    @property
    def info(self) -> ModelInfo | None:
        return self._client.info

    @property
    def last_usage(self) -> Usage | None:
        return self._client.last_usage

    async def aclose(self) -> None:
        await self._client.aclose()

    async def preflight(self) -> ModelInfo:
        """Check once, before the first finding, that the server answers and the model is
        installed, local and able to call tools. Raises AgentModelError."""
        return await self._client.preflight(require_tools=True)

    async def plan(self, view: AgentView) -> PlanDecision:
        system = PLAN_SYSTEM.replace("{max_steps}", str(view.max_steps))
        calls, _ = await self._chat(to_messages(view, system), self._plan_tools)
        if not calls:
            return Finish()
        name, args = calls[0]  # one tool per research step
        if not isinstance(args, dict):
            raise AgentOutputError(
                "the model's tool call arguments are not a JSON object",
                OutputErrorKind.TOOL_CALL_ARGUMENTS,
            )
        # Ollama gives tool calls no id; derive a stable one from the transcript.
        return ToolRequest(call_id=f"call_{len(view.transcript) + 1}", name=name, args=args)

    async def assess(self, view: AgentView) -> str:
        messages = to_messages(view, ASSESS_SYSTEM)
        messages.append(
            {"role": "user", "content": assess_instruction(view.citable_urls, view.problem)}
        )
        calls, content = await self._chat(messages, self._assess_tools)
        if calls:
            _, args = calls[0]
            return args if isinstance(args, str) else json.dumps(args)
        return content

    async def _chat(
        self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> tuple[list[tuple[str, Any]], str]:
        reply = await self._client.chat(messages, tools=tools)
        if reply.done_reason == "length":
            raise self._client.output_limit_error()
        if not reply.tool_calls and not reply.content.strip():
            raise AgentOutputError("the model's reply was empty", OutputErrorKind.EMPTY_REPLY)
        return reply.tool_calls, reply.content
