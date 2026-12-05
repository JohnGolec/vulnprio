"""The real Anthropic SDK wrapper, driven through httpx2's MockTransport (no network)."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Callable
from pathlib import Path
from typing import Any

import anthropic
import httpx2
import pytest

from tests.report_helpers import ALL_PURLS, write_bom
from tests.test_explain_llm import good, three
from vulnprio.config import CacheConfig, Config, LLMConfig
from vulnprio.explain import (
    FALLBACK_BETA,
    OUTPUT_SCHEMA,
    SYSTEM_PROMPT,
    AnthropicLLM,
    ExplanationSource,
    LLMError,
    LLMReply,
    explain_findings,
)

FAKE_KEY = "sk-ant-test-DO-NOT-LOG-1234567890"
CONFIG = LLMConfig(max_retries=0)


def message(text: str | None, stop_reason: str = "end_turn") -> dict[str, Any]:
    content = [{"type": "text", "text": text}] if text is not None else []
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


class Recorder:
    def __init__(self, respond: Callable[[httpx2.Request], httpx2.Response]) -> None:
        self.respond = respond
        self.requests: list[httpx2.Request] = []

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        return self.respond(request)


def client(recorder: Recorder, model: str = "claude-opus-5-5") -> AnthropicLLM:
    transport = httpx2.MockTransport(recorder)
    http = anthropic.DefaultAsyncHttpxClient(transport=transport)
    return AnthropicLLM(FAKE_KEY, model, CONFIG, http_client=http)


def complete(llm: AnthropicLLM, user: str = "hello") -> LLMReply:
    async def run() -> LLMReply:
        try:
            return await llm.complete(SYSTEM_PROMPT, user)
        finally:
            await llm.aclose()

    return asyncio.run(run())


def test_request_shape() -> None:
    recorder = Recorder(lambda request: httpx2.Response(200, json=message('{"explanations": []}')))
    reply = complete(client(recorder), user="the findings")
    assert reply == LLMReply(text='{"explanations": []}', stop_reason="end_turn")

    (request,) = recorder.requests
    assert request.url.path == "/v1/messages"
    assert request.headers["authorization"] == f"Bearer {FAKE_KEY}"  # SDK 2.x auth header
    assert FALLBACK_BETA in request.headers["anthropic-beta"]
    body = json.loads(request.content)
    assert body["model"] == "claude-opus-5-5"
    assert body["max_tokens"] == CONFIG.max_tokens
    assert body["system"] == SYSTEM_PROMPT
    assert body["messages"] == [{"role": "user", "content": "the findings"}]
    assert body["output_config"] == {
        "effort": "medium",
        "format": {"type": "json_schema", "schema": OUTPUT_SCHEMA},
    }
    assert body["fallbacks"] == "default"
    assert "thinking" not in body  # Opus 5.5 always thinks adaptively; effort is the control
    assert "temperature" not in body


def test_model_comes_from_the_caller() -> None:
    recorder = Recorder(lambda request: httpx2.Response(200, json=message("{}")))
    complete(client(recorder, model="claude-sonnet-5-5"))
    assert json.loads(recorder.requests[0].content)["model"] == "claude-sonnet-5-5"


def test_refusal_is_reported() -> None:
    recorder = Recorder(lambda request: httpx2.Response(200, json=message(None, "refusal")))
    assert complete(client(recorder)) == LLMReply(text=None, stop_reason="refusal")


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (401, "authentication failed; check ANTHROPIC_API_KEY"),
        (403, "the API key is not allowed to use this model"),
        (404, "model claude-opus-5-5 not found"),
        (429, "rate limited"),
        (400, "API error (HTTP 400)"),
        (529, "API error (HTTP 529)"),
    ],
)
def test_api_errors_become_safe_llm_errors(status: int, expected: str) -> None:
    body = {"type": "error", "error": {"type": "x", "message": f"echo {FAKE_KEY}"}}
    recorder = Recorder(lambda request: httpx2.Response(status, json=body))
    with pytest.raises(LLMError) as info:
        complete(client(recorder))
    assert str(info.value) == expected
    assert FAKE_KEY not in str(info.value)


def test_connection_errors_become_llm_errors() -> None:
    def fail(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError("no route")

    with pytest.raises(LLMError, match="could not connect"):
        complete(client(Recorder(fail)))


def test_end_to_end_with_real_wrapper() -> None:
    top = three()
    no_fix = good(top[2], action="No fix yet; limit exposure.")
    payload = json.dumps({"explanations": [good(top[0]), good(top[1]), no_fix]})
    recorder = Recorder(lambda request: httpx2.Response(200, json=message(payload)))
    llm = client(recorder)

    async def run() -> Any:
        try:
            return await explain_findings(top, llm, CONFIG)
        finally:
            await llm.aclose()

    explanations, stats = asyncio.run(run())
    assert [e.source for e in explanations] == [ExplanationSource.LLM] * 3
    assert stats.model == "claude-opus-5-5"


# --- Guardrail 7: logging ------------------------------------------------------------------


def test_key_and_prompt_never_logged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Run the CLI with --verbose against an API that rejects the key, and inspect every log."""
    import respx
    from typer.testing import CliRunner

    from tests.enrich_helpers import mock_sources
    from tests.osv_helpers import mock_osv
    from vulnprio.cli import app

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ANTHROPIC_API_KEY", FAKE_KEY)
    marker_requests: list[httpx2.Request] = []

    def reject(request: httpx2.Request) -> httpx2.Response:
        marker_requests.append(request)
        return httpx2.Response(401, json={"type": "error", "error": {"type": "auth"}})

    original = AnthropicLLM.__init__

    def patched(self: AnthropicLLM, api_key: str, model: str, config: LLMConfig, **_: Any) -> None:
        http = anthropic.DefaultAsyncHttpxClient(transport=httpx2.MockTransport(reject))
        original(self, api_key, model, config.model_copy(update={"max_retries": 0}),
                 http_client=http)  # fmt: skip

    monkeypatch.setattr(AnthropicLLM, "__init__", patched)
    bom = write_bom(tmp_path / "bom.json", ALL_PURLS)
    config = tmp_path / "c.toml"
    config.write_text("[http]\nmax_retries = 1\nbackoff_base_seconds = 0\n")
    caplog.set_level(logging.DEBUG)
    with respx.mock(assert_all_called=False) as router:
        mock_osv(router)
        mock_sources(router)
        result = CliRunner().invoke(
            app, ["scan", str(bom), "--verbose", "--config", str(config), "--format", "json"]
        )

    assert result.exit_code == 1  # log4j is in KEV
    assert marker_requests  # the LLM was really called
    report = json.loads(result.stdout)
    notes = {f["explanation"]["note"] for f in report["top_findings"]}
    assert notes == {"LLM unavailable: authentication failed; check ANTHROPIC_API_KEY"}
    everything = caplog.text + result.output
    assert FAKE_KEY not in everything
    assert "UNTRUSTED_ADVISORY_TEXT" not in everything  # no prompt bodies in the logs
    assert "LLM unavailable: authentication failed" in caplog.text


def test_missing_key_uses_templates(tmp_path: Path) -> None:
    import respx

    from tests.enrich_helpers import mock_sources
    from tests.osv_helpers import mock_osv
    from vulnprio.pipeline import ScanOptions, scan

    bom = write_bom(tmp_path / "bom.json", ALL_PURLS)
    with respx.mock(assert_all_called=False) as router:
        mock_osv(router)
        mock_sources(router)
        report = asyncio.run(
            scan(bom, Config(cache=CacheConfig(dir=tmp_path / "c")), ScanOptions(top=2))
        )
    assert {f.explanation.note for f in report.top_findings if f.explanation} == {
        "ANTHROPIC_API_KEY is not set"
    }
    assert report.summary.explanations.llm_enabled is False
