"""The real agent model: Claude through langchain-anthropic.

``plan`` binds the four research tools and returns the first tool call, or Finish when
the reply has none. ``assess`` offers only the submit_assessment tool (strict schema, one
call; current models reject a forced tool_choice, so the prompt asks for it) and returns
its input as JSON for validation; a text reply fails validation and is retried. The SDK
client is built here with the same timeout and retry settings as the explanation path;
its errors become AgentModelError with a safe message (no key, no prompt). This module
imports LangChain, so it is only loaded with --agent.
"""

from __future__ import annotations

import json
import logging

import anthropic
from langchain_anthropic import ChatAnthropic
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage, ToolMessage
from pydantic import SecretStr

from vulnprio.config import LLMConfig
from vulnprio.parsers.common import printable

from .messages import research_request
from .prompts import (
    ASSESS_SYSTEM,
    ASSESSMENT_TOOL,
    PLAN_SYSTEM,
    assess_instruction,
    tool_schemas,
)
from .protocol import AgentModelError, AgentView, Finish, PlanDecision, ToolRequest, Usage

log = logging.getLogger(__name__)

AGENT_MAX_TOKENS = 16000  # thinking is always on with current models


class ClaudeAgentModel:
    def __init__(
        self,
        api_key: str,
        model: str,
        config: LLMConfig,
        *,
        http_client: anthropic.DefaultAsyncHttpxClient | None = None,
    ) -> None:
        self.model = model
        self._client = anthropic.AsyncAnthropic(
            api_key=api_key,
            timeout=config.timeout_seconds,
            max_retries=config.max_retries,
            http_client=http_client,
        )
        chat = ChatAnthropic(
            model=model,
            anthropic_api_key=SecretStr(api_key),
            max_tokens=AGENT_MAX_TOKENS,
            async_client=self._client,
        )
        self._planner = chat.bind_tools(tool_schemas())
        self._assessor = chat.bind_tools(
            [ASSESSMENT_TOOL], tool_choice="auto", parallel_tool_calls=False
        )
        self.last_usage: Usage | None = None  # token counts of the last call

    async def aclose(self) -> None:
        await self._client.close()

    async def plan(self, view: AgentView) -> PlanDecision:
        system = PLAN_SYSTEM.replace("{max_steps}", str(view.max_steps))
        reply = await self._call(self._planner, to_messages(view, system))
        if not reply.tool_calls:
            return Finish()
        call = reply.tool_calls[0]  # one tool per research step
        call_id = call.get("id") or f"call_{len(view.transcript) + 1}"
        return ToolRequest(call_id=call_id, name=call["name"], args=dict(call.get("args") or {}))

    async def assess(self, view: AgentView) -> str:
        messages = to_messages(view, ASSESS_SYSTEM)
        messages.append(HumanMessage(assess_instruction(view.citable_urls, view.problem)))
        reply = await self._call(self._assessor, messages)
        if reply.tool_calls:
            return json.dumps(reply.tool_calls[0].get("args") or {})
        return reply.text

    async def _call(self, runnable: object, messages: list[BaseMessage]) -> AIMessage:
        self.last_usage = None
        try:
            reply = await runnable.ainvoke(messages)  # type: ignore[attr-defined]
        except anthropic.AuthenticationError:
            raise AgentModelError("authentication failed; check ANTHROPIC_API_KEY") from None
        except anthropic.PermissionDeniedError:
            raise AgentModelError("the API key is not allowed to use this model") from None
        except anthropic.NotFoundError:
            raise AgentModelError(f"model {printable(self.model, 64)} not found") from None
        except anthropic.RateLimitError:
            raise AgentModelError("rate limited") from None
        except anthropic.BadRequestError as exc:
            raise AgentModelError(f"API error (HTTP 400): {self._reason(exc)}") from None
        except anthropic.APIStatusError as exc:
            raise AgentModelError(f"API error (HTTP {exc.status_code})") from None
        except anthropic.APITimeoutError:
            raise AgentModelError("request timed out") from None
        except anthropic.APIConnectionError:
            raise AgentModelError("could not connect to the API") from None
        except anthropic.AnthropicError as exc:
            raise AgentModelError(f"SDK error ({type(exc).__name__})") from None
        if not isinstance(reply, AIMessage):
            raise AgentModelError("unexpected reply type")
        usage = reply.usage_metadata
        if usage is not None:
            self.last_usage = Usage(usage["input_tokens"], usage["output_tokens"])
        return reply

    def _reason(self, exc: anthropic.APIStatusError) -> str:
        """The API's own error message (no request content), with the key redacted."""
        body = exc.body if isinstance(exc.body, dict) else {}
        error = body.get("error")
        message = error.get("message") if isinstance(error, dict) else None
        if not isinstance(message, str) or not message.strip():
            return "invalid request"
        key = self._client.api_key
        if key:
            message = message.replace(key, "[redacted]")
        return printable(message, 200)


def to_messages(view: AgentView, system: str) -> list[BaseMessage]:
    """The finding, then each research step as an assistant tool call and its result."""
    messages: list[BaseMessage] = [
        SystemMessage(system),
        HumanMessage(research_request(view)),
    ]
    for turn in view.transcript:
        messages.append(
            AIMessage(
                content="",
                tool_calls=[
                    {"name": turn.tool, "args": turn.args, "id": turn.call_id, "type": "tool_call"}
                ],
            )
        )
        messages.append(ToolMessage(content=turn.result, tool_call_id=turn.call_id))
    return messages
