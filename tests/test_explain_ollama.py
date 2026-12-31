"""Local explanations (OllamaLLM) through httpx's MockTransport: the same checks as Claude."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

import httpx
import pytest

from tests.test_agent_ollama import FakeOllama, chat_reply
from tests.test_scoring import finding, rank_one
from vulnprio.config import LLMConfig, OllamaConfig
from vulnprio.explain import (
    OUTPUT_SCHEMA,
    SYSTEM_PROMPT,
    Explanation,
    ExplanationSource,
    ExplanationStats,
    LLMError,
    OllamaLLM,
    explain_findings,
)
from vulnprio.scoring import RankedFinding

MODEL = "gpt-oss:20b"
CONFIG = LLMConfig()


def top_two() -> list[RankedFinding]:
    return [
        rank_one(finding("CVE-2026-0001", cvss=9.0, fixed="2.0.0")),
        rank_one(finding("CVE-2026-0002", cvss=5.0, fixed=None, package="other")),
    ]


def good_reply(**changes: str) -> dict[str, Any]:
    items = [
        {
            "cve_id": "CVE-2026-0001",
            "why_it_matters": "CVSS 9.0: an attacker can take over the service.",
            "recommended_action": "Upgrade pkg from 1.0.0 to 2.0.0.",
        },
        {
            "cve_id": "CVE-2026-0002",
            "why_it_matters": "A moderate issue with CVSS 5.0.",
            "recommended_action": "No fixed version is available; restrict access.",
        },
    ]
    items[0].update(changes)
    return chat_reply(json.dumps({"explanations": items}))


def make_llm(server: FakeOllama, name: str = MODEL, **settings: Any) -> OllamaLLM:
    return OllamaLLM(name, OllamaConfig(**settings), transport=httpx.MockTransport(server.handle))


def explain(
    server: FakeOllama, **settings: Any
) -> tuple[tuple[Explanation, ...], ExplanationStats]:
    llm = make_llm(server, **settings)

    async def go() -> tuple[tuple[Explanation, ...], ExplanationStats]:
        try:
            return await explain_findings(top_two(), llm, CONFIG)
        finally:
            await llm.aclose()

    return asyncio.run(go())


def preflight(server: FakeOllama, name: str = MODEL) -> None:
    llm = make_llm(server, name)

    async def go() -> None:
        try:
            await llm.preflight()
        finally:
            await llm.aclose()

    asyncio.run(go())


# --- Requests and replies -------------------------------------------------------------------


def test_request_asks_for_the_output_schema_and_sends_no_tools() -> None:
    server = FakeOllama([good_reply()])
    explain(server)
    (body,) = server.bodies()
    assert body["format"] == OUTPUT_SCHEMA
    assert "tools" not in body
    assert body["stream"] is False
    assert (body["truncate"], body["shift"]) == (False, False)
    assert body["options"] == {
        "num_ctx": 32768,
        "num_predict": 4096,
        "temperature": 0.0,
        "seed": 42,
    }
    assert "think" not in body
    assert [m["role"] for m in body["messages"]] == ["system", "user"]
    assert body["messages"][0]["content"] == SYSTEM_PROMPT
    assert "CVE-2026-0001" in body["messages"][1]["content"]


def test_think_is_sent_when_configured() -> None:
    server = FakeOllama([good_reply()])
    explain(server, think="low")
    assert server.bodies()[0]["think"] == "low"


def test_valid_reply_passes_the_same_checks() -> None:
    explanations, stats = explain(FakeOllama([good_reply()]))
    assert [e.source for e in explanations] == [ExplanationSource.LLM] * 2
    assert explanations[0].recommended_action == "Upgrade pkg from 1.0.0 to 2.0.0."
    assert (stats.model, stats.validated, stats.retried, stats.fell_back) == (MODEL, 2, 0, 0)


def test_a_wrong_version_is_rejected_by_the_fact_check() -> None:
    reply = good_reply(recommended_action="Upgrade pkg to 9.9.9.")
    explanations, stats = explain(FakeOllama([reply]))
    assert explanations[0].source is ExplanationSource.TEMPLATE
    assert "names version 9.9.9" in explanations[0].note
    assert (stats.validated, stats.rejected) == (1, 1)


def test_invalid_json_is_retried_once() -> None:
    explanations, stats = explain(FakeOllama([chat_reply("not json"), good_reply()]))
    assert stats.retried == 1
    assert all(e.source is ExplanationSource.LLM for e in explanations)


def test_output_limit_is_reported_as_max_tokens() -> None:
    cut = chat_reply('{"explanations": [{"cve_id": "CVE-20', done_reason="length")
    explanations, _ = explain(FakeOllama([cut, cut]))
    assert all("(output hit max_tokens)" in e.note for e in explanations)


def test_empty_reply_is_retried_then_falls_back() -> None:
    empty = chat_reply("", thinking="SECRET-THINKING")
    explanations, stats = explain(FakeOllama([empty, empty]))
    assert stats.retried == 1
    assert {e.note for e in explanations} == {"LLM output rejected: empty response twice"}


def test_thinking_is_never_returned() -> None:
    llm = make_llm(FakeOllama([chat_reply("THE-ANSWER", thinking="THINKING")]))
    reply = asyncio.run(llm.complete("system", "user"))
    asyncio.run(llm.aclose())
    assert (reply.text, reply.stop_reason) == ("THE-ANSWER", "stop")


@pytest.mark.parametrize(
    ("item", "message"),
    [
        (
            httpx.ConnectError("refused"),
            "cannot connect to Ollama at http://127.0.0.1:11434; start it with: ollama serve",
        ),
        (httpx.ReadTimeout("slow"), "Ollama did not answer within 300s"),
        (httpx.Response(500, json={"error": "SECRET-PROMPT failed"}), "Ollama error (HTTP 500)"),
        (
            httpx.Response(200, json=chat_reply("x", remote_host="https://ollama.com")),
            f"model {MODEL} runs on a remote host",
        ),
    ],
)
def test_errors_fall_back_with_a_safe_note(item: Any, message: str) -> None:
    explanations, stats = explain(FakeOllama([item]))
    assert stats.fell_back == 2
    notes = {e.note for e in explanations}
    assert len(notes) == 1
    (note,) = notes
    assert note.startswith(f"LLM unavailable: {message}")
    assert "SECRET" not in note


def test_nothing_from_prompts_or_replies_is_logged(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    reply = good_reply(why_it_matters="REPLY-MARKER: CVSS 9.0.")
    explain(FakeOllama([reply]))
    assert "REPLY-MARKER" not in caplog.text


# --- Preflight ------------------------------------------------------------------------------


def test_preflight_does_not_need_tool_support() -> None:
    server = FakeOllama(show={"capabilities": ["completion"]})
    preflight(server)
    assert server.paths() == ["/api/version", "/api/tags", "/api/show"]


@pytest.mark.parametrize(
    ("server", "name", "message"),
    [
        (FakeOllama(), "gemma4:cloud", "cloud model, which runs off this machine"),
        (FakeOllama(version={"version": "0.12.5"}), MODEL, "too old"),
        (FakeOllama(tags={"models": []}), MODEL, f"run: ollama pull {MODEL}"),
        (
            FakeOllama(show={"capabilities": ["completion"], "remote_model": "x"}),
            MODEL,
            "runs on a remote host",
        ),
    ],
)
def test_preflight_failures_are_llm_errors(server: FakeOllama, name: str, message: str) -> None:
    with pytest.raises(LLMError, match=message):
        preflight(server, name)


def test_bad_model_name_is_an_llm_error() -> None:
    with pytest.raises(LLMError, match="not a valid Ollama model name"):
        OllamaLLM("bad name", OllamaConfig())
