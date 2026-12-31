"""The Ollama agent model, driven through httpx's MockTransport: no server, no network."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from pathlib import Path
from typing import Any, TypeVar

import httpx
import pytest
import respx

from tests.agent_helpers import LOG4SHELL_CVE, log4shell, mock_agent_sources, no_sleep
from tests.test_scoring import rank_one
from vulnprio import ollama_client
from vulnprio.agent import ollama
from vulnprio.agent.claude import to_messages as claude_messages
from vulnprio.agent.factory import open_agent_model
from vulnprio.agent.models import AgentResult, AgentSource, ExploitMaturity, IssueKind
from vulnprio.agent.ollama import OllamaAgentModel, ollama_tools, to_messages
from vulnprio.agent.prompts import (
    ASSESS_SYSTEM,
    ASSESSMENT_TOOL,
    ASSESSMENT_TOOL_NAME,
    assess_instruction,
    tool_schemas,
)
from vulnprio.agent.protocol import (
    AgentModelError,
    AgentOutputError,
    AgentView,
    Finish,
    ToolRequest,
    Turn,
)
from vulnprio.agent.runner import research_findings
from vulnprio.agent.tools import KEV_CATALOG_URL, TOOL_OPEN
from vulnprio.config import Config, HTTPConfig, OllamaConfig, Provider, agent_config_for
from vulnprio.ollama_client import ModelInfo, check_model_name, is_cloud_name
from vulnprio.sources.cache import JsonCache
from vulnprio.sources.http import HttpClient
from vulnprio.sources.nvd import NvdClient
from vulnprio.sources.osv import OsvClient
from vulnprio.sources.ratelimit import RateLimiter

MODEL = "gpt-oss:20b"
DIGEST = "sha256:" + "ab" * 32
FINDING = {"cve_id": LOG4SHELL_CVE, "package": "log4j-core"}
TURN = Turn(call_id="call_1", tool="check_kev", args={}, result="CVE is in KEV")
VIEW = AgentView(FINDING, (TURN,), max_steps=8)
ASSESSMENT: dict[str, Any] = {
    "cve_id": LOG4SHELL_CVE,
    "exploit_maturity": "unknown",
    "evidence": [],
    "confidence": "low",
}
T = TypeVar("T")


# --- A scripted Ollama server ---------------------------------------------------------------


def chat_reply(
    content: str = "",
    tool_calls: list[dict[str, Any]] | None = None,
    *,
    thinking: str | None = None,
    **extra: Any,
) -> dict[str, Any]:
    message: dict[str, Any] = {"role": "assistant", "content": content}
    if tool_calls is not None:
        message["tool_calls"] = tool_calls
    if thinking is not None:
        message["thinking"] = thinking
    return {
        "model": MODEL,
        "created_at": "2026-12-31T12:00:00Z",
        "message": message,
        "done": True,
        "done_reason": "stop",
        "prompt_eval_count": 900,
        "eval_count": 40,
        **extra,
    }


def tool_call(name: str, arguments: Any = None) -> dict[str, Any]:
    function = {"index": 0, "name": name, "arguments": {} if arguments is None else arguments}
    return {"type": "function", "function": function}


ChatItem = dict[str, Any] | httpx.Response | Exception


class FakeOllama:
    """Answers /api/version, /api/tags and /api/show, and scripted /api/chat replies."""

    def __init__(
        self,
        chat: Sequence[ChatItem] = (),
        *,
        tags: dict[str, Any] | httpx.Response | None = None,
        show: dict[str, Any] | httpx.Response | None = None,
        version: dict[str, Any] | httpx.Response | None = None,
    ) -> None:
        self.chat = list(chat)
        self.tags = tags or {
            "models": [
                {"name": "other:7b", "model": "other:7b", "digest": "sha256:00"},
                {"name": MODEL, "model": MODEL, "digest": DIGEST},
            ]
        }
        self.show = show or {
            "capabilities": ["completion", "tools", "thinking"],
            "details": {"format": "gguf", "quantization_level": "MXFP4"},
            "thinking": {"values": ["low", "medium", "high"], "default": "medium"},
        }
        self.version = version or {"version": "0.30.0"}
        self.requests: list[httpx.Request] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        routes: dict[str, dict[str, Any] | httpx.Response] = {
            "/api/version": self.version,
            "/api/tags": self.tags,
            "/api/show": self.show,
        }
        path = request.url.path
        if path == "/api/chat":
            item = self.chat.pop(0)
            if isinstance(item, Exception):
                raise item
            return item if isinstance(item, httpx.Response) else httpx.Response(200, json=item)
        found = routes.get(path)
        if found is None:
            return httpx.Response(404, json={"error": "not found"})
        return found if isinstance(found, httpx.Response) else httpx.Response(200, json=found)

    def bodies(self, path: str = "/api/chat") -> list[dict[str, Any]]:
        return [json.loads(r.content) for r in self.requests if r.url.path == path]

    def paths(self) -> list[str]:
        return [r.url.path for r in self.requests]


def make_model(server: FakeOllama, name: str = MODEL, **settings: Any) -> OllamaAgentModel:
    return OllamaAgentModel(
        name, OllamaConfig(**settings), transport=httpx.MockTransport(server.handle)
    )


def use(model: OllamaAgentModel, action: Callable[[OllamaAgentModel], Awaitable[T]]) -> T:
    async def go() -> T:
        try:
            return await action(model)
        finally:
            await model.aclose()

    return asyncio.run(go())


def plan(server: FakeOllama, view: AgentView = VIEW, **settings: Any) -> Any:
    return use(make_model(server, **settings), lambda m: m.plan(view))


def assess(server: FakeOllama, view: AgentView = VIEW, **settings: Any) -> str:
    return use(make_model(server, **settings), lambda m: m.assess(view))


def preflight(server: FakeOllama, name: str = MODEL, **settings: Any) -> ModelInfo:
    return use(make_model(server, name, **settings), lambda m: m.preflight())


# --- Requests -------------------------------------------------------------------------------


def test_plan_request_body() -> None:
    server = FakeOllama([chat_reply("Done.")])
    plan(server)
    (body,) = server.bodies()
    assert body["model"] == MODEL
    assert body["stream"] is False
    assert body["truncate"] is False
    assert body["shift"] is False
    assert body["options"] == {
        "num_ctx": 32768,
        "num_predict": 4096,
        "temperature": 0.0,
        "seed": 42,
    }
    assert "think" not in body  # unset: the model's default applies
    assert body["tools"] == ollama_tools(tool_schemas())
    assert [t["function"]["name"] for t in body["tools"]] == [
        "fetch_advisory",
        "fetch_nvd",
        "check_kev",
        "fetch_reference",
    ]
    roles = [m["role"] for m in body["messages"]]
    assert roles == ["system", "user", "assistant", "tool"]
    assert "at most 8 tool calls" in body["messages"][0]["content"]
    assert "{max_steps}" not in body["messages"][0]["content"]
    assert LOG4SHELL_CVE in body["messages"][1]["content"]
    assert body["messages"][2]["tool_calls"] == [
        {"type": "function", "function": {"name": "check_kev", "arguments": {}}}
    ]
    assert body["messages"][3] == {
        "role": "tool",
        "tool_name": "check_kev",
        "content": "CVE is in KEV",
    }


def test_assess_request_sends_only_the_assessment_tool() -> None:
    server = FakeOllama([chat_reply(tool_calls=[tool_call(ASSESSMENT_TOOL_NAME, ASSESSMENT)])])
    view = AgentView(FINDING, (TURN,), 8, citable_urls=(KEV_CATALOG_URL,), problem="bad id")
    assess(server, view)
    (body,) = server.bodies()
    assert [t["function"]["name"] for t in body["tools"]] == [ASSESSMENT_TOOL_NAME]
    assert body["messages"][0]["content"] == ASSESS_SYSTEM
    assert body["messages"][-1] == {
        "role": "user",
        "content": assess_instruction((KEV_CATALOG_URL,), "bad id"),
    }


def test_custom_options_reach_the_request() -> None:
    server = FakeOllama([chat_reply("Done.")])
    plan(server, num_ctx=8192, max_output_tokens=1024, temperature=0.3, seed=7)
    (body,) = server.bodies()
    assert body["options"] == {"num_ctx": 8192, "num_predict": 1024, "temperature": 0.3, "seed": 7}


@pytest.mark.parametrize("think", [True, False, "low", "high"])
def test_think_is_sent_only_when_configured(think: bool | str) -> None:
    server = FakeOllama([chat_reply("Done.")])
    plan(server, think=think)
    assert server.bodies()[0]["think"] == think


def test_tool_conversion() -> None:
    (converted,) = ollama_tools([ASSESSMENT_TOOL])
    assert converted == {
        "type": "function",
        "function": {
            "name": ASSESSMENT_TOOL_NAME,
            "description": ASSESSMENT_TOOL["description"],
            "parameters": ASSESSMENT_TOOL["input_schema"],
        },
    }
    assert "strict" not in json.dumps(converted)  # Anthropic-only
    for anthropic, tool in zip(tool_schemas(), ollama_tools(tool_schemas()), strict=True):
        assert tool["function"]["name"] == anthropic["name"]
        assert tool["function"]["parameters"] == anthropic["input_schema"]


def test_messages_match_the_claude_messages() -> None:
    turns = (TURN, Turn("call_2", "fetch_reference", {"url": "https://x.test/a"}, "page text"))
    view = AgentView(FINDING, turns, max_steps=8)
    ours = to_messages(view, "system text")
    theirs = claude_messages(view, "system text")
    assert len(ours) == len(theirs)
    assert [m["content"] for m in ours if m["role"] != "assistant"] == [
        m.content for m in theirs if type(m).__name__ != "AIMessage"
    ]
    claude_calls = [
        (c["name"], c["args"]) for m in theirs for c in getattr(m, "tool_calls", None) or []
    ]
    ollama_calls = [
        (c["function"]["name"], c["function"]["arguments"])
        for m in ours
        for c in m.get("tool_calls", [])
    ]
    assert ollama_calls == claude_calls


# --- Replies --------------------------------------------------------------------------------


def test_first_tool_call_becomes_the_request_with_a_stable_id() -> None:
    server = FakeOllama([chat_reply(tool_calls=[tool_call("fetch_nvd")])])
    assert plan(server) == ToolRequest(call_id="call_2", name="fetch_nvd", args={})
    server = FakeOllama([chat_reply(tool_calls=[tool_call("check_kev")])])
    first = AgentView(FINDING, (), max_steps=8)
    assert plan(server, first) == ToolRequest(call_id="call_1", name="check_kev", args={})


def test_several_tool_calls_use_the_first() -> None:
    calls = [tool_call("fetch_reference", {"url": "https://x.test/a"}), tool_call("fetch_nvd")]
    decision = plan(FakeOllama([chat_reply(tool_calls=calls)]))
    assert decision == ToolRequest("call_2", "fetch_reference", {"url": "https://x.test/a"})


def test_text_without_a_tool_call_finishes() -> None:
    assert isinstance(plan(FakeOllama([chat_reply("I have enough evidence.")])), Finish)
    assert isinstance(plan(FakeOllama([chat_reply("Done.", tool_calls=[])])), Finish)


def test_unknown_tool_and_wrong_types_are_passed_on_for_call_tool() -> None:
    server = FakeOllama([chat_reply(tool_calls=[tool_call("run_shell", {"cmd": "id"})])])
    assert plan(server) == ToolRequest("call_2", "run_shell", {"cmd": "id"})
    server = FakeOllama([chat_reply(tool_calls=[tool_call("fetch_reference", {"url": 42})])])
    assert plan(server) == ToolRequest("call_2", "fetch_reference", {"url": 42})


@pytest.mark.parametrize("arguments", ['{"url": "https://x.test"}', ["a"], 3])
def test_plan_arguments_that_are_not_an_object_are_an_output_error(arguments: Any) -> None:
    server = FakeOllama([chat_reply(tool_calls=[tool_call("fetch_reference", arguments)])])
    with pytest.raises(AgentOutputError, match="not a JSON object"):
        plan(server)


def test_tool_call_without_a_name_is_an_output_error() -> None:
    server = FakeOllama([chat_reply(tool_calls=[{"function": {"arguments": {}}}])])
    with pytest.raises(AgentOutputError, match="without a name"):
        plan(server)


def test_assess_returns_the_tool_arguments_as_json() -> None:
    server = FakeOllama([chat_reply(tool_calls=[tool_call(ASSESSMENT_TOOL_NAME, ASSESSMENT)])])
    assert json.loads(assess(server)) == ASSESSMENT


def test_assess_text_and_string_arguments_are_returned_unchanged() -> None:
    assert assess(FakeOllama([chat_reply('{"cve_id": "x"')])) == '{"cve_id": "x"'
    server = FakeOllama([chat_reply(tool_calls=[tool_call(ASSESSMENT_TOOL_NAME, "not json")])])
    assert assess(server) == "not json"


@pytest.mark.parametrize(
    "reply",
    [
        chat_reply(""),
        chat_reply("   ", tool_calls=[]),
        chat_reply("", thinking="secret thoughts about the finding"),
    ],
)
def test_empty_reply_is_an_output_error(reply: dict[str, Any]) -> None:
    with pytest.raises(AgentOutputError, match="reply was empty") as plan_error:
        plan(FakeOllama([reply]))
    with pytest.raises(AgentOutputError, match="reply was empty"):
        assess(FakeOllama([reply]))
    assert "secret" not in str(plan_error.value)


def test_thinking_is_never_returned() -> None:
    reply = chat_reply("THE-ANSWER", thinking="THINKING-TEXT")
    assert assess(FakeOllama([reply])) == "THE-ANSWER"


# --- Errors (setup problems and bad output) -------------------------------------------------


def test_output_limit_is_an_output_error() -> None:
    reply = chat_reply('{"cve_id": "CVE-', done_reason="length")
    with pytest.raises(AgentOutputError, match="output limit"):
        assess(FakeOllama([reply]))


def test_unparsable_tool_call_is_an_output_error_without_the_output() -> None:
    reply = httpx.Response(
        500, json={"error": "error parsing tool call: raw='SECRET-MODEL-OUTPUT', err=EOF"}
    )
    with pytest.raises(AgentOutputError) as caught:
        plan(FakeOllama([reply]))
    assert str(caught.value) == "Ollama could not parse the model's tool call"


@pytest.mark.parametrize(
    ("reply", "message"),
    [
        (
            httpx.Response(400, json={"error": f"{MODEL} does not support tools"}),
            f"model {MODEL} does not support tool calling",
        ),
        (
            httpx.Response(404, json={"error": f"model '{MODEL}' not found"}),
            f"model {MODEL} is not installed; run: ollama pull {MODEL}",
        ),
        (
            httpx.Response(500, json={"error": "model requires more system memory (40 GiB)"}),
            f"not enough memory to run {MODEL} (HTTP 500)",
        ),
        (
            httpx.Response(400, json={"error": "input length exceeds the context length"}),
            "the prompt filled the context window (32768 tokens); raise [ollama] num_ctx",
        ),
        (
            httpx.Response(500, json={"error": "something about SECRET-PROMPT went wrong"}),
            "Ollama error (HTTP 500)",
        ),
        (httpx.Response(502, text="<html>bad gateway</html>"), "Ollama error (HTTP 502)"),
        (httpx.Response(200, text="not json"), "Ollama's reply is not a JSON object"),
        (
            httpx.Response(200, json={**chat_reply("x"), "done": False}),
            "Ollama's reply is incomplete",
        ),
        (
            httpx.Response(200, json=chat_reply("x", prompt_eval_count=32768)),
            "the prompt filled the context window (32768 tokens); raise [ollama] num_ctx",
        ),
    ],
)
def test_setup_errors_have_safe_messages(reply: httpx.Response, message: str) -> None:
    with pytest.raises(AgentModelError) as caught:
        plan(FakeOllama([reply]))
    assert type(caught.value) is AgentModelError  # not an output error
    assert str(caught.value) == message


def test_server_not_running() -> None:
    server = FakeOllama([httpx.ConnectError("connection refused")])
    with pytest.raises(AgentModelError) as caught:
        plan(server)
    assert str(caught.value) == (
        "cannot connect to Ollama at http://127.0.0.1:11434; start it with: ollama serve"
    )


def test_slow_chat_call_is_a_result() -> None:
    with pytest.raises(AgentOutputError, match=r"did not answer within 300s"):
        plan(FakeOllama([httpx.ReadTimeout("slow")]))


def test_request_timeout_covers_the_whole_call() -> None:
    async def slow(_request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(5)
        return httpx.Response(200, json=chat_reply("late"))

    model = OllamaAgentModel(
        MODEL, OllamaConfig(request_timeout_seconds=0.05), transport=httpx.MockTransport(slow)
    )
    with pytest.raises(AgentOutputError, match=r"did not answer within 0.05s"):
        use(model, lambda m: m.plan(VIEW))


def test_slow_preflight_is_a_setup_problem() -> None:
    def slow(_request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow")

    model = OllamaAgentModel(MODEL, OllamaConfig(), transport=httpx.MockTransport(slow))
    with pytest.raises(AgentModelError, match=r"did not answer within 300s") as caught:
        use(model, lambda m: m.preflight())
    assert type(caught.value) is AgentModelError


def test_connect_timeout_is_a_setup_problem() -> None:
    with pytest.raises(AgentModelError, match="start it with: ollama serve") as caught:
        plan(FakeOllama([httpx.ConnectTimeout("no route")]))
    assert type(caught.value) is AgentModelError


# --- Preflight ------------------------------------------------------------------------------


def test_preflight_success_records_the_model_details() -> None:
    server = FakeOllama()
    info = preflight(server)
    assert info == ModelInfo(server_version="0.30.0", digest=DIGEST, quantization="MXFP4")
    assert server.paths() == ["/api/version", "/api/tags", "/api/show"]
    assert server.bodies("/api/show") == [{"model": MODEL}]


def test_preflight_matches_an_untagged_name_as_latest() -> None:
    tags = {"models": [{"name": "llama3.2:latest", "model": "llama3.2:latest"}]}
    preflight(FakeOllama(tags=tags), "llama3.2")


def test_preflight_server_not_running() -> None:
    def refuse(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    model = OllamaAgentModel(MODEL, OllamaConfig(), transport=httpx.MockTransport(refuse))
    with pytest.raises(AgentModelError, match="start it with: ollama serve"):
        use(model, lambda m: m.preflight())


@pytest.mark.parametrize(
    "server",
    [
        FakeOllama(tags={"models": [{"name": "other:7b"}]}),
        FakeOllama(show=httpx.Response(404, json={"error": "model not found"})),
    ],
)
def test_preflight_model_not_installed(server: FakeOllama) -> None:
    with pytest.raises(AgentModelError) as caught:
        preflight(server)
    assert str(caught.value) == f"model {MODEL} is not installed; run: ollama pull {MODEL}"


def test_preflight_model_without_tools() -> None:
    server = FakeOllama(show={"capabilities": ["completion"]})
    with pytest.raises(AgentModelError, match=f"model {MODEL} does not support tool calling"):
        preflight(server)


@pytest.mark.parametrize("version", ["0.12.6", "0.12.10", "0.30.0", "1.0.0"])
def test_preflight_accepts_ollama_0_12_6_or_later(version: str) -> None:
    preflight(FakeOllama(version={"version": version}))


@pytest.mark.parametrize(
    ("version", "message"),
    [
        ("0.12.5", "Ollama 0.12.5 is too old: vulnprio needs 0.12.6 or later"),
        ("0.12.6-rc1", "Ollama 0.12.6-rc1 is too old"),
        ("0.0.0", "Ollama 0.0.0 is too old"),  # a source build without a version
        ("dev\x1b[31m", r"unrecognized version \(dev\?\[31m\)"),
    ],
)
def test_preflight_refuses_older_or_unknown_versions(version: str, message: str) -> None:
    server = FakeOllama(version={"version": version})
    with pytest.raises(AgentModelError, match=message):
        preflight(server)
    assert server.paths() == ["/api/version"]  # nothing about the model was sent


def test_preflight_needs_a_version() -> None:
    with pytest.raises(AgentModelError, match="no version"):
        preflight(FakeOllama(version={"other": 1}))


def test_preflight_think_value_must_be_supported() -> None:
    server = FakeOllama(
        show={"capabilities": ["tools", "thinking"], "thinking": {"values": [True]}}
    )
    with pytest.raises(AgentModelError, match=r'think = "high" is not supported .*true'):
        preflight(server, think="high")
    preflight(server, think=True)
    preflight(server, think=False)  # always accepted


def test_preflight_think_needs_a_thinking_model() -> None:
    server = FakeOllama(show={"capabilities": ["tools"]})
    with pytest.raises(AgentModelError, match="does not support thinking"):
        preflight(server, think="low")
    preflight(server)  # unset is fine


def test_factory_closes_the_client_when_preflight_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    closed: list[bool] = []
    server = FakeOllama(show={"capabilities": []})

    class Tracked(OllamaAgentModel):
        def __init__(self, model: str, config: OllamaConfig) -> None:
            super().__init__(model, config, transport=httpx.MockTransport(server.handle))

        async def aclose(self) -> None:
            closed.append(True)
            await super().aclose()

    monkeypatch.setattr(ollama, "OllamaAgentModel", Tracked)
    with pytest.raises(AgentModelError, match="tool calling"):
        asyncio.run(open_agent_model(Provider.OLLAMA, MODEL, Config()))
    assert closed == [True]


def test_factory_needs_no_api_key_for_ollama(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    server = FakeOllama()
    monkeypatch.setattr(
        ollama,
        "OllamaAgentModel",
        lambda m, c: OllamaAgentModel(m, c, transport=httpx.MockTransport(server.handle)),
    )

    async def go() -> str:
        model = await open_agent_model(Provider.OLLAMA, MODEL, Config())
        await model.aclose()
        return model.model

    assert asyncio.run(go()) == MODEL


# --- Security rules -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name", ["gpt-oss:120b-cloud", "qwen3-coder:480b-cloud", "gemma4:cloud", "GEMMA4:CLOUD"]
)
def test_cloud_model_names_are_refused_before_any_request(name: str) -> None:
    assert is_cloud_name(name)
    server = FakeOllama()
    with pytest.raises(AgentModelError, match="cloud model, which runs off this machine"):
        preflight(server, name)
    assert server.requests == []


def test_local_names_are_not_cloud_names() -> None:
    for name in ("gpt-oss:20b", "cloud", "cloudy/model:7b", "hf.co/u/cloud-model:Q4_K_M"):
        assert not is_cloud_name(name)


@pytest.mark.parametrize(
    "server",
    [
        FakeOllama(tags={"models": [{"name": MODEL, "remote_host": "https://ollama.com:443"}]}),
        FakeOllama(tags={"models": [{"name": MODEL, "remote_model": "gpt-oss:20b"}]}),
        FakeOllama(show={"capabilities": ["tools"], "remote_host": "https://ollama.com:443"}),
        FakeOllama(show={"capabilities": ["tools"], "remote_model": "gpt-oss:20b"}),
    ],
)
def test_remote_models_are_refused_in_preflight(server: FakeOllama) -> None:
    with pytest.raises(AgentModelError, match="runs on a remote host"):
        preflight(server)


def test_remote_reply_is_refused_on_every_chat_call() -> None:
    reply = chat_reply("Done.", remote_host="https://ollama.com:443", remote_model="x")
    with pytest.raises(AgentModelError, match="runs on a remote host"):
        plan(FakeOllama([reply]))


def test_allow_remote_accepts_cloud_and_remote_models() -> None:
    tags = {"models": [{"name": "gemma4:cloud", "remote_host": "https://ollama.com:443"}]}
    show = {"capabilities": ["tools"], "remote_model": "gemma4"}
    preflight(FakeOllama(tags=tags, show=show), "gemma4:cloud", allow_remote=True)
    reply = chat_reply("Done.", remote_host="https://ollama.com:443")
    assert isinstance(plan(FakeOllama([reply]), allow_remote=True), Finish)


def test_client_ignores_proxy_settings_and_redirects(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "all_proxy"):
        monkeypatch.setenv(var, "http://proxy.invalid:3128")
    model = OllamaAgentModel(MODEL, OllamaConfig())
    try:
        assert model._client._http.trust_env is False
        assert model._client._http.follow_redirects is False
        assert model._client._http._mounts == {}  # no proxy transport, although the env names one
    finally:
        asyncio.run(model.aclose())


def test_redirects_are_not_followed() -> None:
    server = FakeOllama([httpx.Response(307, headers={"Location": "http://evil.example/api/chat"})])
    with pytest.raises(AgentModelError, match=r"redirect \(HTTP 307\); not followed"):
        plan(server)
    assert [str(r.url) for r in server.requests] == ["http://127.0.0.1:11434/api/chat"]


def test_large_reply_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ollama_client, "MAX_REPLY_BYTES", 1024)
    big = chat_reply("x" * 2000)
    with pytest.raises(AgentModelError, match="larger than 1 KB"):
        plan(FakeOllama([big]))


def test_large_streamed_reply_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ollama_client, "MAX_REPLY_BYTES", 1024)

    async def chunks() -> AsyncIterator[bytes]:
        for _ in range(100):
            yield b"x" * 100

    with pytest.raises(AgentModelError, match="larger than 1 KB"):
        plan(FakeOllama([httpx.Response(200, content=chunks())]))


@pytest.mark.parametrize(
    "name",
    ["", " gpt-oss", "-x", "../etc/passwd", "a b", "x;rm -rf", "x:", "a\x1b[31m", "a" * 81],
)
def test_bad_model_names_are_refused(name: str) -> None:
    with pytest.raises(AgentModelError, match="not a valid Ollama model name") as caught:
        check_model_name(name)
    assert all(ch.isprintable() for ch in str(caught.value))


@pytest.mark.parametrize(
    "name", ["gpt-oss:20b", "qwen3.5:9b", "llama3.2", "hf.co/bartowski/Llama-3.2-3B-GGUF:Q4_K_M"]
)
def test_good_model_names(name: str) -> None:
    assert check_model_name(name) == name


def test_bad_base_url_is_refused_by_the_model_too() -> None:
    config = OllamaConfig.model_construct(base_url="http://example.com:11434", allow_remote=False)
    with pytest.raises(AgentModelError, match="must be on this machine"):
        OllamaAgentModel(MODEL, config)


def test_prompts_replies_and_thinking_are_never_logged(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    finding = {"cve_id": LOG4SHELL_CVE, "package": "PROMPT-MARKER"}
    turn = Turn("call_1", "check_kev", {}, "TOOL-RESULT-MARKER")
    view = AgentView(finding, (turn,), max_steps=8)
    server = FakeOllama(
        [
            chat_reply("REPLY-MARKER", thinking="THINKING-MARKER"),
            chat_reply("REPLY-MARKER", thinking="THINKING-MARKER"),
            httpx.Response(500, json={"error": "error parsing tool call: raw='OUTPUT-MARKER'"}),
        ]
    )

    async def calls(model: OllamaAgentModel) -> None:
        await model.preflight()
        await model.plan(view)
        await model.assess(view)
        with pytest.raises(AgentOutputError):
            await model.plan(view)

    use(make_model(server), calls)
    for marker in ("PROMPT", "TOOL-RESULT", "REPLY", "THINKING", "OUTPUT"):
        assert f"{marker}-MARKER" not in caplog.text


# --- Through the graph: the existing guardrails still apply ---------------------------------


def run_graph_with(model: OllamaAgentModel, tmp_path: Path) -> AgentResult:
    async def go() -> AgentResult:
        cache = JsonCache(tmp_path, 3600)
        try:
            async with HttpClient(HTTPConfig(max_retries=0), sleep=no_sleep) as http:
                (result,), _ = await research_findings(
                    [rank_one(log4shell())],
                    model,
                    osv=OsvClient(http, cache),
                    nvd=NvdClient(http, cache, limiter=RateLimiter(100, 1.0, sleep=no_sleep)),
                    http=http,
                    config=agent_config_for(Config(), Provider.OLLAMA),
                )
            return result
        finally:
            await model.aclose()

    with respx.mock(assert_all_called=False) as router:
        mock_agent_sources(router)
        return asyncio.run(go())


def test_refused_tool_calls_and_validation_still_apply(tmp_path: Path) -> None:
    unfetched: dict[str, Any] = {**ASSESSMENT, "exploit_maturity": "poc_public"}
    unfetched["evidence"] = [{"url": "https://evil.example/poc", "summary": "A PoC."}]
    server = FakeOllama(
        [
            chat_reply(tool_calls=[tool_call("fetch_nvd")]),
            chat_reply(tool_calls=[tool_call("run_shell", {"cmd": "id"})]),
            chat_reply(tool_calls=[tool_call("fetch_reference", {"url": 42})]),
            chat_reply("Enough."),
            chat_reply(tool_calls=[tool_call(ASSESSMENT_TOOL_NAME, unfetched)]),
            chat_reply(tool_calls=[tool_call(ASSESSMENT_TOOL_NAME, ASSESSMENT)]),
        ]
    )
    result = run_graph_with(make_model(server), tmp_path)
    assert result.source is AgentSource.AGENT
    assert result.assessment.exploit_maturity is ExploitMaturity.UNKNOWN
    assert result.steps == 3
    assert [i.kind for i in result.issues] == [IssueKind.EVIDENCE]  # rejected, then retried

    bodies = server.bodies()
    tool_results = [m["content"] for m in bodies[3]["messages"] if m["role"] == "tool"]
    assert TOOL_OPEN in tool_results[0]  # NVD text is still marked untrusted
    assert tool_results[1] == "Refused: unknown tool."
    assert tool_results[2].startswith("Refused: invalid arguments")


def test_output_error_in_the_graph_falls_back_to_unknown(tmp_path: Path) -> None:
    server = FakeOllama([chat_reply("", thinking="...")])
    result = run_graph_with(make_model(server), tmp_path)
    assert result.source is AgentSource.FALLBACK
    assert result.note == "unusable model output: the model's reply was empty"
