"""Load and validate config.toml.

Every setting has a built-in default equal to the value in the shipped config.toml,
so the tool runs without a config file. Unknown keys are rejected so typos fail loudly.
"""

from __future__ import annotations

import os
import re
import tomllib
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

DEFAULT_MODEL = "claude-opus-5-5"
MODEL_ENV_VAR = "VULNPRIO_MODEL"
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


class Config(_Section):
    scoring: ScoringConfig = ScoringConfig()
    llm: LLMConfig = LLMConfig()
    http: HTTPConfig = HTTPConfig()
    cache: CacheConfig = CacheConfig()
    input: InputConfig = InputConfig()
    agent: AgentConfig = AgentConfig()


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


def nvd_api_key() -> str | None:
    """The optional NVD API key, from NVD_API_KEY."""
    return os.environ.get(NVD_API_KEY_ENV_VAR, "").strip() or None
