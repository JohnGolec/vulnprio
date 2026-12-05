"""Load and validate config.toml.

Every setting has a built-in default equal to the value in the shipped config.toml,
so the tool runs without a config file. Unknown keys are rejected so typos fail loudly.
"""

from __future__ import annotations

import os
import tomllib
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

DEFAULT_MODEL = "claude-opus-5-5"
MODEL_ENV_VAR = "VULNPRIO_MODEL"
API_KEY_ENV_VAR = "ANTHROPIC_API_KEY"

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


class Config(_Section):
    scoring: ScoringConfig = ScoringConfig()
    llm: LLMConfig = LLMConfig()
    http: HTTPConfig = HTTPConfig()
    cache: CacheConfig = CacheConfig()
    input: InputConfig = InputConfig()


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
