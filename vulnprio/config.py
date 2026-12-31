"""Load and validate config.toml.

Every setting has a built-in default equal to the value in the shipped config.toml,
so the tool runs without a config file. Unknown keys are rejected so typos fail loudly.
"""

from __future__ import annotations

import os
import re
import tomllib
from enum import StrEnum
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    ValidationError,
    field_validator,
    model_validator,
)

from vulnprio.parsers.common import printable

DEFAULT_MODEL = "claude-opus-5-5"
# The Claude model: explanations, and the agent with the anthropic provider.
MODEL_ENV_VAR = "VULNPRIO_MODEL"
# The provider for the explanations and the agent (anthropic or ollama), and the Ollama
# model. Each provider has its own model variable, so one name never has to mean two things.
PROVIDER_ENV_VAR = "VULNPRIO_PROVIDER"
OLLAMA_MODEL_ENV_VAR = "VULNPRIO_OLLAMA_MODEL"
API_KEY_ENV_VAR = "ANTHROPIC_API_KEY"
# Optional. Without it, NVD requests stay under the free rate limit.
NVD_API_KEY_ENV_VAR = "NVD_API_KEY"

# A config file is a few hundred bytes; anything far larger is a mistake.
_MAX_CONFIG_BYTES = 64 * 1024


class ConfigError(Exception):
    """The config file is missing, unreadable or invalid."""


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ScoringConfig(_Section):
    epss_probability_threshold: float = Field(default=0.10, ge=0.0, le=1.0)
    epss_percentile_threshold: float = Field(default=0.95, ge=0.0, le=1.0)
    cvss_threshold: float = Field(default=7.0, ge=0.0, le=10.0)


class LLMConfig(_Section):
    max_advisory_chars: int = Field(default=1000, ge=100, le=10_000)
    effort: Literal["low", "medium", "high", "xhigh", "max"] = "medium"
    timeout_seconds: float = Field(default=120.0, gt=0)
    max_retries: int = Field(default=2, ge=0, le=10)
    max_tokens: int = Field(default=16000, ge=1024, le=64000)
    max_findings_per_request: int = Field(default=10, ge=1, le=50)


class HTTPConfig(_Section):
    timeout_seconds: float = Field(default=20.0, gt=0)
    max_retries: int = Field(default=3, ge=0, le=10)
    backoff_base_seconds: float = Field(default=0.5, ge=0)
    concurrency: int = Field(default=10, ge=1, le=100)


class CacheConfig(_Section):
    dir: Path = Path(".vulnprio-cache")
    ttl_hours: float = Field(default=24.0, ge=0)


class InputConfig(_Section):
    max_file_mb: float = Field(default=50.0, gt=0)

    @property
    def max_file_bytes(self) -> int:
        return int(self.max_file_mb * 1024 * 1024)


# A plain DNS name with at least two labels: no scheme, port, path or wildcard.
_DOMAIN = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


class AgentConfig(_Section):
    # Tool calls allowed per finding (--agent-max-steps overrides it). Hitting it gives
    # "unknown".
    max_steps: int = Field(default=8, ge=1, le=50)
    # Wall-clock limit per finding, in seconds. Hitting it gives "unknown".
    timeout_seconds: float = Field(default=60.0, gt=0, le=600)
    # Findings researched at the same time.
    concurrency: int = Field(default=3, ge=1, le=10)
    # Extra domains fetch_reference may read, on top of the built-in allowlist
    # (github.com, exploit-db.com, nvd.nist.gov, cisa.gov). Subdomains are included.
    vendor_domains: tuple[str, ...] = ()
    # Fetched reference text is cut to this many characters before the model sees it.
    max_reference_chars: int = Field(default=4000, ge=500, le=20_000)
    # Reference pages larger than this are refused.
    max_reference_kb: int = Field(default=2048, ge=64, le=16_384)
    # vulnprio eval-agent fails when precision for "exploit found" is below this.
    eval_min_precision: float = Field(default=0.8, ge=0.0, le=1.0)

    @field_validator("vendor_domains")
    @classmethod
    def _check_domains(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        cleaned = tuple(d.strip().lower().rstrip(".") for d in value)
        bad = [d for d in cleaned if not _DOMAIN.match(d)]
        if bad:
            raise ValueError(f"not a plain domain name: {', '.join(bad)}")
        return cleaned


class Provider(StrEnum):
    ANTHROPIC = "anthropic"
    OLLAMA = "ollama"


LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def check_ollama_url(url: str, *, allow_remote: bool) -> str:
    """Return ``url`` as ``scheme://host[:port]``, or raise ValueError.

    Only http or https, with no credentials, path, query or fragment, and on this machine
    unless ``allow_remote``.
    """
    if any(ch.isspace() or ch in "\\?#" or not ch.isprintable() for ch in url):
        raise ValueError("base_url must be scheme://host[:port], with no query or fragment")
    parts = urlsplit(url)
    try:
        port = parts.port
    except ValueError:
        raise ValueError("base_url has an invalid port") from None
    if parts.scheme not in ("http", "https"):
        raise ValueError("base_url must start with http:// or https://")
    if parts.username is not None or parts.password is not None:
        raise ValueError("base_url must not contain credentials")
    if parts.path not in ("", "/"):
        raise ValueError("base_url must not have a path")
    host = (parts.hostname or "").lower()
    if not host:
        raise ValueError("base_url has no host")
    if not allow_remote and host not in LOOPBACK_HOSTS:
        raise ValueError(
            "base_url must be on this machine (127.0.0.1, ::1 or localhost); "
            "set allow_remote = true to use another server"
        )
    shown = f"[{host}]" if ":" in host else host
    return f"{parts.scheme}://{shown}" + (f":{port}" if port is not None else "")


class OllamaConfig(_Section):
    # The Ollama server. It is read from the config file only, never from .env or
    # OLLAMA_HOST: a .env file or environment in an untrusted checkout must not be able to
    # send finding data and tool output to another machine.
    base_url: str = "http://127.0.0.1:11434"
    # Allow a server that is not on this machine, or a cloud model run through the local
    # server. Either sends the prompts off this machine.
    allow_remote: bool = False
    # Context window sent with every request (tokens).
    num_ctx: int = Field(default=32768, ge=2048, le=1_048_576)
    # Output budget per request (sent as num_predict); thinking draws from it too.
    max_output_tokens: int = Field(default=4096, ge=256, le=131_072)
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    seed: int = Field(default=42, ge=0, le=2**31 - 1)
    # Unset: the model's default. Otherwise true, false, "low", "medium" or "high".
    think: StrictBool | Literal["low", "medium", "high"] | None = None
    # Per model call, in seconds.
    request_timeout_seconds: float = Field(default=300.0, gt=0, le=3600)
    # Replace [agent] timeout_seconds and concurrency with --provider ollama.
    finding_timeout_seconds: float = Field(default=600.0, gt=0, le=3600)
    concurrency: int = Field(default=1, ge=1, le=10)

    @model_validator(mode="after")
    def _check_url(self) -> OllamaConfig:
        check_ollama_url(self.base_url, allow_remote=self.allow_remote)
        return self


class Config(_Section):
    scoring: ScoringConfig = ScoringConfig()
    llm: LLMConfig = LLMConfig()
    http: HTTPConfig = HTTPConfig()
    cache: CacheConfig = CacheConfig()
    input: InputConfig = InputConfig()
    agent: AgentConfig = AgentConfig()
    ollama: OllamaConfig = OllamaConfig()


def load_config(path: Path | None = None) -> Config:
    """Return the config from ``path``, or the built-in defaults when ``path`` is None."""
    if path is None:
        return Config()
    try:
        size = path.stat().st_size
        if size > _MAX_CONFIG_BYTES:
            raise ConfigError(f"Config file {path} is too large ({size} bytes).")
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ConfigError(f"Config file not found: {path}") from exc
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"Cannot read config file {path}: {exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Config file {path} is not valid TOML: {exc}") from exc
    try:
        return Config.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(f"Invalid config in {path}:\n{exc}") from exc


def model_id() -> str:
    """The Claude model to use, from VULNPRIO_MODEL or the default."""
    return os.environ.get(MODEL_ENV_VAR, "").strip() or DEFAULT_MODEL


# An Ollama model name: optional host and namespaces, a name and an optional tag, for
# example gpt-oss:20b or hf.co/user/Repo-GGUF:Q4_K_M.
_SEGMENT = r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}"
_TAG = r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}"
OLLAMA_MODEL_NAME = re.compile(rf"^{_SEGMENT}(?:/{_SEGMENT}){{0,3}}(?::{_TAG})?$")


def resolve_provider(cli: Provider | None = None) -> Provider:
    """--provider, else VULNPRIO_PROVIDER, else anthropic."""
    if cli is not None:
        return cli
    raw = os.environ.get(PROVIDER_ENV_VAR, "").strip().lower()
    if not raw:
        return Provider.ANTHROPIC
    try:
        return Provider(raw)
    except ValueError:
        choices = ", ".join(p.value for p in Provider)
        raise ConfigError(f"{PROVIDER_ENV_VAR} must be one of: {choices}") from None


def resolve_model(provider: Provider, cli: str | None = None) -> str:
    """The model for ``provider``, used for the explanations and the agent.

    anthropic: --model, else VULNPRIO_MODEL, else the default Claude model.
    ollama: --model, else VULNPRIO_OLLAMA_MODEL; there is no default.
    """
    name = (cli or "").strip()
    if provider is Provider.ANTHROPIC:
        return name or model_id()
    name = name or os.environ.get(OLLAMA_MODEL_ENV_VAR, "").strip()
    if not name:
        raise ConfigError(
            f"--provider ollama needs a model: pass --model NAME or set {OLLAMA_MODEL_ENV_VAR} "
            "(for example gpt-oss:20b)"
        )
    if not OLLAMA_MODEL_NAME.match(name):
        raise ConfigError(f"not a valid Ollama model name: {printable(name, 80)}")
    return name


def agent_config_for(config: Config, provider: Provider) -> AgentConfig:
    """The [agent] settings in effect for ``provider``.

    The [agent] timeout and concurrency suit a hosted API; a local model would time out on
    most findings, so Ollama uses its own values from [ollama].
    """
    if provider is Provider.OLLAMA:
        return config.agent.model_copy(
            update={
                "timeout_seconds": config.ollama.finding_timeout_seconds,
                "concurrency": config.ollama.concurrency,
            }
        )
    return config.agent


def nvd_api_key() -> str | None:
    """The optional NVD API key, from NVD_API_KEY."""
    return os.environ.get(NVD_API_KEY_ENV_VAR, "").strip() or None
