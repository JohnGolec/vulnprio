"""The real agent model (langchain-anthropic), driven through httpx2's MockTransport."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

import anthropic
import httpx2
import pytest

from tests.agent_helpers import LOG4SHELL_CVE
from tests.test_anthropic_client import FAKE_KEY, Recorder
from vulnprio.agent.claude import ClaudeAgentModel, to_messages
from vulnprio.agent.prompts import ASSESSMENT_TOOL_NAME, tool_schemas
from vulnprio.agent.protocol import (
    AgentModelError,
    AgentView,
    Finish,
    PlanDecision,
    ToolRequest,
    Turn,
)
from vulnprio.config import LLMConfig

FINDING = {"cve_id": LOG4SHELL_CVE, "package": "log4j-core"}
TURN = Turn(call_id="toolu_1", tool="check_kev", args={}, result="CVE is in KEV")


def reply(content: list[dict[str, Any]], stop_reason: str = "tool_use") -> dict[str, Any]:
    return {
        "id": "msg_test",
        "type": "message",
        "role": "assistant",
        "model": "claude-opus-5-5",
        "content": content,
        "stop_reason": stop_reason,
        "stop_sequence": None,
        "usage": {"input_tokens": 10, "output_tokens": 10},
    }


def tool_use(name: str, args: dict[str, Any], call_id: str = "toolu_9") -> dict[str, Any]:
    return {"type": "tool_use", "id": call_id, "name": name, "input": args}


def model_for(recorder: Recorder) -> ClaudeAgentModel:
    http = anthropic.DefaultAsyncHttpxClient(transport=httpx2.MockTransport(recorder))
    return ClaudeAgentModel(FAKE_KEY, "claude-opus-5-5", LLMConfig(max_retries=0), http_client=http)


def plan(recorder: Recorder, view: AgentView) -> PlanDecision:
    async def go() -> PlanDecision:
        model = model_for(recorder)
        try:
            return await model.plan(view)
        finally:
            await model.aclose()

    return asyncio.run(go())


def assess(recorder: Recorder, view: AgentView) -> str:
    async def go() -> str:
        model = model_for(recorder)
        try:
            return await model.assess(view)
        finally:
            await model.aclose()

    return asyncio.run(go())


def body(recorder: Recorder) -> dict[str, Any]:
    parsed: dict[str, Any] = json.loads(recorder.requests[-1].content)
    return parsed


def test_plan_returns_the_first_tool_call() -> None:
    recorder = Recorder(
        lambda _r: httpx2.Response(
            200,
            json=reply(
                [
                    tool_use("fetch_nvd", {}, "toolu_a"),
                    tool_use("check_kev", {}, "toolu_b"),  # only one tool per step
                ]
            ),
        )
    )
    decision = plan(recorder, AgentView(FINDING, (TURN,), max_steps=8))
    assert decision == ToolRequest(call_id="toolu_a", name="fetch_nvd", args={})

    sent = body(recorder)
    assert sent["model"] == "claude-opus-5-5"
    assert sorted(t["name"] for t in sent["tools"]) == sorted(
        ["fetch_advisory", "fetch_nvd", "check_kev", "fetch_reference"]
    )
    system = sent["system"] if isinstance(sent["system"], str) else sent["system"][0]["text"]
    assert "at most 8 tool calls" in system
    assert "{max_steps}" not in system
    # History: the finding, then the earlier tool call and its result.
    roles = [m["role"] for m in sent["messages"]]
    assert roles[0] == "user"
    assert "assistant" in roles
    assert recorder.requests[-1].headers["authorization"] == f"Bearer {FAKE_KEY}"


def test_plan_without_a_tool_call_finishes() -> None:
    recorder = Recorder(
        lambda _r: httpx2.Response(
            200, json=reply([{"type": "text", "text": "Enough evidence."}], "end_turn")
        )
    )
    assert plan(recorder, AgentView(FINDING, (), max_steps=8)) == Finish()


def test_assess_offers_only_the_assessment_tool() -> None:
    args = {
        "cve_id": LOG4SHELL_CVE,
        "exploit_maturity": "weaponized",
        "evidence": [],
        "confidence": "high",
    }
    recorder = Recorder(
        lambda _r: httpx2.Response(200, json=reply([tool_use(ASSESSMENT_TOOL_NAME, args)]))
    )
    view = AgentView(
        FINDING,
        (TURN,),
        max_steps=8,
        citable_urls=("https://www.cisa.gov/known-exploited-vulnerabilities-catalog",),
        problem="evidence URL was not fetched",
    )
    raw = assess(recorder, view)
    assert json.loads(raw) == args
    sent = body(recorder)
    # Current models reject a forced tool_choice: offer one strict tool and ask for it.
    assert sent["tool_choice"] == {"type": "auto", "disable_parallel_tool_use": True}
    assert [t["name"] for t in sent["tools"]] == [ASSESSMENT_TOOL_NAME]
    assert sent["tools"][0]["strict"] is True
    assert sent["max_tokens"] == 16000
    last = json.dumps(sent["messages"][-1])
    assert "known-exploited-vulnerabilities-catalog" in last
    assert "previous assessment was rejected: evidence URL was not fetched" in last
    assert f"calling the {ASSESSMENT_TOOL_NAME} tool" in last


def test_assess_text_reply_is_returned_for_validation() -> None:
    recorder = Recorder(
        lambda _r: httpx2.Response(
            200, json=reply([{"type": "text", "text": "It is weaponized."}], "end_turn")
        )
    )
    assert assess(recorder, AgentView(FINDING, (TURN,), max_steps=8)) == "It is weaponized."


def test_bad_request_shows_the_api_reason_without_the_key() -> None:
    message = f'tool_choice: type "tool" is not supported for this model. key={FAKE_KEY}'
    recorder = Recorder(
        lambda _r: httpx2.Response(
            400,
            json={"type": "error", "error": {"type": "invalid_request_error", "message": message}},
        )
    )
    with pytest.raises(AgentModelError) as info:
        plan(recorder, AgentView(FINDING, (), max_steps=8))
    text = str(info.value)
    assert text.startswith('API error (HTTP 400): tool_choice: type "tool" is not supported')
    assert FAKE_KEY not in text
    assert "[redacted]" in text


@pytest.mark.parametrize(
    ("status", "message"),
    [
        (401, "authentication failed; check ANTHROPIC_API_KEY"),
        (404, "model claude-opus-5-5 not found"),
        (429, "rate limited"),
        (500, "API error (HTTP 500)"),
    ],
)
def test_api_errors_become_safe_messages(status: int, message: str) -> None:
    recorder = Recorder(
        lambda _r: httpx2.Response(
            status, json={"type": "error", "error": {"type": "x", "message": f"echo {FAKE_KEY}"}}
        )
    )
    with pytest.raises(AgentModelError) as info:
        plan(recorder, AgentView(FINDING, (), max_steps=8))
    assert str(info.value) == message
    assert FAKE_KEY not in str(info.value)


def test_messages_carry_tool_results_in_order() -> None:
    messages = to_messages(AgentView(FINDING, (TURN,), max_steps=8), "system text")
    kinds = [type(m).__name__ for m in messages]
    assert kinds == ["SystemMessage", "HumanMessage", "AIMessage", "ToolMessage"]
    assert LOG4SHELL_CVE in str(messages[1].content)
    assert messages[3].content == "CVE is in KEV"


def test_tool_schemas_match_the_registry() -> None:
    schemas = {s["name"]: s for s in tool_schemas()}
    assert schemas["check_kev"]["input_schema"]["properties"] == {}
    assert schemas["fetch_reference"]["input_schema"]["required"] == ["url"]
    assert schemas["fetch_reference"]["input_schema"]["additionalProperties"] is False


def test_verbose_logging_keeps_prompt_loggers_quiet() -> None:
    from vulnprio.cli import _setup_logging

    _setup_logging(verbose=True)
    for name in ("langchain", "langchain_core", "langchain_anthropic", "langgraph", "langsmith"):
        assert logging.getLogger(name).level == logging.WARNING
