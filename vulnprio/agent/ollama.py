"""The local agent model: an open-weight model served by Ollama, over its native API.

``plan`` sends the four research tools to ``POST /api/chat`` and returns the first tool
call, or Finish when the reply has none. ``assess`` sends only submit_assessment and
returns its arguments as JSON, or the reply text when there is no tool call; validation
then decides. Nothing is repaired or guessed. Every request carries the same options
(num_ctx, num_predict, temperature, seed), ``truncate`` and ``shift`` set to false so that
Ollama fails instead of silently dropping the start of the prompt (which holds the
security rules), and ``think`` only when it is configured.

Before the first finding, ``preflight`` checks that the server is Ollama 0.12.6 or later
(the first release that honors ``truncate`` and ``shift``; older servers ignore them and drop
old messages to fit), that the model is installed and supports tools, that it is not a cloud
model, and that the think setting fits it.

Privacy and safety:
- The server must be on this machine unless [ollama] allow_remote is true. So must the
  model: Ollama can run cloud models through the local server, so a loopback URL does not
  prove that data stays here. A model whose tag is "cloud" or ends in "-cloud", or that
  /api/tags, /api/show or any chat reply reports as remote, is refused.
- The HTTP client ignores proxy settings from the environment and never follows a
  redirect, so neither can move the traffic. Reply bodies are size-limited.
- Prompts, tool results, replies and thinking text are never logged, stored or returned:
  thinking is dropped unread. Ollama's error text is used only to classify an error and is
  never shown, because it can quote the model's output.

Errors: AgentOutputError when the model's own output was unusable, or a chat call took
longer than [ollama] request_timeout_seconds (a result to score), and AgentModelError for
everything else (a setup problem). This module uses httpx only: no
LangChain, no Ollama SDK.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

import httpx
from packaging.version import InvalidVersion, Version

from vulnprio.config import OLLAMA_MODEL_NAME, OllamaConfig, check_ollama_url
from vulnprio.parsers.common import printable
from vulnprio.sources.http import user_agent

from .messages import research_request
from .prompts import ASSESS_SYSTEM, ASSESSMENT_TOOL, PLAN_SYSTEM, assess_instruction, tool_schemas
from .protocol import (
    AgentModelError,
    AgentOutputError,
    AgentView,
    Finish,
    OutputErrorKind,
    PlanDecision,
    ToolRequest,
    Usage,
)

# The largest reply body read from Ollama. A chat reply is bounded by num_predict; /api/show
# carries the model's template and license, which are rarely over a few hundred KB.
MAX_REPLY_BYTES = 4 * 1024 * 1024
CONNECT_TIMEOUT_SECONDS = 10.0
# The first release whose /api/chat honors truncate and shift (ollama/ollama#12582).
MIN_OLLAMA_VERSION = Version("0.12.6")
CHAT_PATH = "/api/chat"
TOOLS_CAPABILITY = "tools"
THINKING_CAPABILITY = "thinking"


@dataclass(frozen=True)
class ModelInfo:
    """What preflight learned about the server and the model. No prompt data."""

    server_version: str
    digest: str | None
    quantization: str | None


def check_model_name(name: str) -> str:
    if not OLLAMA_MODEL_NAME.match(name):
        raise AgentModelError(f"not a valid Ollama model name: {printable(name, 80)}")
    return name


def is_cloud_name(name: str) -> bool:
    """True when the model's tag is "cloud" or ends in "-cloud" (an Ollama cloud model)."""
    last = name.rsplit("/", 1)[-1]
    if ":" not in last:
        return False
    tag = last.rsplit(":", 1)[1].lower()
    return tag == "cloud" or tag.endswith("-cloud")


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
        self.model = check_model_name(model)
        self._config = config
        try:
            self.base_url = check_ollama_url(config.base_url, allow_remote=config.allow_remote)
        except ValueError as exc:
            raise AgentModelError(str(exc)) from None
        self.info: ModelInfo | None = None
        self.last_usage: Usage | None = None  # token counts of the last chat call
        self._plan_tools = ollama_tools(tool_schemas())
        self._assess_tools = ollama_tools([ASSESSMENT_TOOL])
        timeout = config.request_timeout_seconds
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            timeout=httpx.Timeout(timeout, connect=min(CONNECT_TIMEOUT_SECONDS, timeout)),
            headers={"User-Agent": user_agent(), "Accept": "application/json"},
            trust_env=False,  # proxy variables cannot move the traffic
            follow_redirects=False,  # nor can a redirect
            transport=transport,
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    # --- Preflight ----------------------------------------------------------------------

    async def preflight(self) -> ModelInfo:
        """Check once, before the first finding, that the server answers and the model is
        installed, local and able to call tools. Raises AgentModelError."""
        name = printable(self.model, 80)
        if is_cloud_name(self.model) and not self._config.allow_remote:
            raise AgentModelError(
                f"{name} is an Ollama cloud model, which runs off this machine; "
                "set [ollama] allow_remote = true to use it"
            )
        version = (await self._call("GET", "/api/version")).get("version")
        if not isinstance(version, str) or not version.strip():
            raise AgentModelError("Ollama's /api/version reply has no version")
        _check_version(version)
        entry = _find_model(await self._call("GET", "/api/tags"), self.model)
        if entry is None:
            raise AgentModelError(_not_installed(self.model))
        self._check_local(entry)
        show = await self._call("POST", "/api/show", {"model": self.model})
        self._check_local(show)
        capabilities = show.get("capabilities")
        capabilities = capabilities if isinstance(capabilities, list) else []
        if TOOLS_CAPABILITY not in capabilities:
            raise AgentModelError(
                f"model {name} does not support tool calling (Ollama lists no "
                f"'{TOOLS_CAPABILITY}' capability); pick a model that does"
            )
        self._check_think(show, capabilities)
        details = show.get("details")
        details = details if isinstance(details, Mapping) else {}
        self.info = ModelInfo(
            server_version=printable(version, 40),
            digest=_short(entry.get("digest")),
            quantization=_short(details.get("quantization_level")),
        )
        return self.info

    def _check_local(self, data: Mapping[str, Any]) -> None:
        if self._config.allow_remote:
            return
        if data.get("remote_host") or data.get("remote_model"):
            raise AgentModelError(
                f"model {printable(self.model, 80)} runs on a remote host (an Ollama cloud "
                "model); set [ollama] allow_remote = true to use it"
            )

    def _check_think(self, show: Mapping[str, Any], capabilities: list[Any]) -> None:
        think = self._config.think
        if think is None or think is False:  # false is always accepted
            return
        name = printable(self.model, 80)
        thinking = show.get("thinking")
        values = thinking.get("values") if isinstance(thinking, Mapping) else None
        if isinstance(values, list):
            if not any(type(v) is type(think) and v == think for v in values):
                shown = ", ".join(
                    printable(json.dumps(v), 20) for v in values[:10] if isinstance(v, bool | str)
                )
                raise AgentModelError(
                    f"[ollama] think = {json.dumps(think)} is not supported by {name} "
                    f"(it supports: {shown or 'none'})"
                )
        elif THINKING_CAPABILITY not in capabilities:
            raise AgentModelError(f"model {name} does not support thinking; unset [ollama] think")

    # --- The AgentModel interface -----------------------------------------------------------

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

    # --- HTTP ---------------------------------------------------------------------------

    async def _chat(
        self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> tuple[list[tuple[str, Any]], str]:
        """One chat call. Returns the tool calls as (name, arguments) and the text."""
        c = self._config
        body: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "tools": tools,
            "stream": False,
            # Fail rather than drop the start of the prompt or shift the context.
            "truncate": False,
            "shift": False,
            "options": {
                "num_ctx": c.num_ctx,
                "num_predict": c.max_output_tokens,
                "temperature": c.temperature,
                "seed": c.seed,
            },
        }
        if c.think is not None:
            body["think"] = c.think
        self.last_usage = None
        data = await self._call("POST", CHAT_PATH, body)
        self.last_usage = _usage(data)
        self._check_local(data)
        if data.get("done") is not True:
            raise AgentModelError("Ollama's reply is incomplete")
        prompt_tokens = data.get("prompt_eval_count")
        # Preflight already requires a server that honors truncate; this is a second check.
        if isinstance(prompt_tokens, int) and prompt_tokens >= c.num_ctx:
            raise self._context_full()
        if data.get("done_reason") == "length":
            raise AgentOutputError(
                f"the model reached the output limit ({c.max_output_tokens} tokens, "
                "[ollama] max_output_tokens)",
                OutputErrorKind.OUTPUT_LIMIT,
            )
        message = data.get("message")
        if not isinstance(message, Mapping):
            raise AgentModelError("Ollama's reply has no message")
        content = message.get("content") or ""
        if not isinstance(content, str):
            raise AgentModelError("Ollama's reply has a malformed message")
        calls = _tool_calls(message.get("tool_calls"))
        # message["thinking"] is never read.
        if not calls and not content.strip():
            raise AgentOutputError("the model's reply was empty", OutputErrorKind.EMPTY_REPLY)
        return calls, content

    async def _call(
        self, method: str, path: str, body: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        timeout = self._config.request_timeout_seconds
        try:
            async with asyncio.timeout(timeout):
                async with self._client.stream(method, path, json=body) as response:
                    status = response.status_code
                    raw = await _read_limited(response)
        except (httpx.ConnectError, httpx.ConnectTimeout):
            raise AgentModelError(
                f"cannot connect to Ollama at {self.base_url}; start it with: ollama serve"
            ) from None
        except (TimeoutError, httpx.ReadTimeout):
            # A slow chat call is the model's own result on this machine; a slow preflight
            # call is a setup problem.
            message = (
                f"Ollama did not answer within {timeout:g}s ([ollama] request_timeout_seconds)"
            )
            if path == CHAT_PATH:
                raise AgentOutputError(message, OutputErrorKind.REQUEST_TIMEOUT) from None
            raise AgentModelError(message) from None
        except httpx.HTTPError as exc:
            raise AgentModelError(f"HTTP error talking to Ollama ({type(exc).__name__})") from None
        if 300 <= status < 400:
            raise AgentModelError(f"Ollama answered with a redirect (HTTP {status}); not followed")
        data = _json_object(raw)
        if status >= 400 or (data is not None and "error" in data):
            raise self._error(status, data)
        if data is None:
            raise AgentModelError("Ollama's reply is not a JSON object")
        return data

    def _error(self, status: int, data: Mapping[str, Any] | None) -> AgentModelError:
        """A safe error for an Ollama error reply. Ollama's own text only picks the message:
        it is never shown, because it can quote the model's output."""
        raw = data.get("error") if data is not None else None
        text = raw.lower() if isinstance(raw, str) else ""
        name = printable(self.model, 80)
        if "pars" in text and ("tool" in text or "json" in text):
            return AgentOutputError(
                "Ollama could not parse the model's tool call",
                OutputErrorKind.TOOL_CALL_UNPARSABLE,
            )
        if status == 404:
            return AgentModelError(_not_installed(self.model))
        if "does not support tools" in text:
            return AgentModelError(f"model {name} does not support tool calling")
        if "does not support thinking" in text:
            return AgentModelError(f"model {name} does not support thinking; unset [ollama] think")
        if "context" in text and any(w in text for w in ("exceed", "too long", "length")):
            return self._context_full()
        if "memory" in text:
            return AgentModelError(f"not enough memory to run {name} (HTTP {status})")
        if status in (401, 403):
            return AgentModelError(f"Ollama refused the request (HTTP {status})")
        return AgentModelError(f"Ollama error (HTTP {status})")

    def _context_full(self) -> AgentModelError:
        return AgentModelError(
            f"the prompt filled the context window ({self._config.num_ctx} tokens); "
            "raise [ollama] num_ctx"
        )


def _check_version(version: str) -> None:
    shown = printable(version, 40)
    try:
        parsed = Version(version)
    except InvalidVersion:
        raise AgentModelError(
            f"Ollama reports an unrecognized version ({shown}); vulnprio needs "
            f"{MIN_OLLAMA_VERSION} or later"
        ) from None
    if parsed < MIN_OLLAMA_VERSION:
        raise AgentModelError(
            f"Ollama {shown} is too old: vulnprio needs {MIN_OLLAMA_VERSION} or later, which "
            "refuses an over-long prompt instead of dropping its start; update Ollama"
        )


def _usage(data: Mapping[str, Any]) -> Usage | None:
    """The token counts Ollama reported: prompt_eval_count and eval_count."""
    prompt, output = data.get("prompt_eval_count"), data.get("eval_count")
    if isinstance(prompt, int) and isinstance(output, int):
        return Usage(input_tokens=prompt, output_tokens=output)
    return None


def _not_installed(model: str) -> str:
    name = printable(model, 80)
    return f"model {name} is not installed; run: ollama pull {name}"


def _find_model(tags: Mapping[str, Any], model: str) -> Mapping[str, Any] | None:
    """The /api/tags entry for ``model``; a name without a tag means ":latest"."""
    wanted = {model}
    if ":" not in model.rsplit("/", 1)[-1]:
        wanted.add(f"{model}:latest")
    models = tags.get("models")
    for entry in models if isinstance(models, list) else []:
        if isinstance(entry, Mapping) and (
            entry.get("name") in wanted or entry.get("model") in wanted
        ):
            return entry
    return None


def _tool_calls(raw: Any) -> list[tuple[str, Any]]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise AgentModelError("Ollama's reply has malformed tool calls")
    calls = []
    for item in raw:
        function = item.get("function") if isinstance(item, Mapping) else None
        name = function.get("name") if isinstance(function, Mapping) else None
        if not isinstance(name, str) or not name:
            raise AgentOutputError(
                "the model made a tool call without a name", OutputErrorKind.TOOL_CALL_NAME
            )
        args = function.get("arguments") if isinstance(function, Mapping) else None
        calls.append((name, {} if args is None else args))
    return calls


async def _read_limited(response: httpx.Response) -> bytes:
    declared = response.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > MAX_REPLY_BYTES:
        raise _too_large()
    chunks: list[bytes] = []
    size = 0
    async for chunk in response.aiter_bytes():
        size += len(chunk)
        if size > MAX_REPLY_BYTES:
            raise _too_large()
        chunks.append(chunk)
    return b"".join(chunks)


def _too_large() -> AgentModelError:
    return AgentModelError(f"Ollama's reply is larger than {MAX_REPLY_BYTES // 1024} KB")


def _json_object(raw: bytes) -> dict[str, Any] | None:
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _short(value: Any) -> str | None:
    return printable(value, 100) if isinstance(value, str) and value else None
