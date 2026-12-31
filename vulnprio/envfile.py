"""Load vulnprio's own settings from a .env file.

Only the variables vulnprio reads (the Anthropic API key, the provider, the Claude and
Ollama model names and the optional NVD API key) are taken from the file, and a variable
already set in the environment always wins. Everything else in the file is ignored, so a
.env in an untrusted checkout cannot set, say, HTTPS_PROXY and route the tool's traffic
(including the API key) through someone else's server. For the same reason the Ollama
server URL is not one of them: it comes from the config file only, so a .env file cannot
send finding data and tool output to another machine.

Supported syntax: ``KEY=value``, an optional ``export`` prefix, single or double quotes
around the value, blank lines and ``#`` comments (whole-line, or after an unquoted value).
"""

from __future__ import annotations

import logging
import os
import re
from collections.abc import Iterable
from pathlib import Path

from vulnprio.config import (
    API_KEY_ENV_VAR,
    MODEL_ENV_VAR,
    NVD_API_KEY_ENV_VAR,
    OLLAMA_MODEL_ENV_VAR,
    PROVIDER_ENV_VAR,
)

log = logging.getLogger(__name__)

DEFAULT_ENV_FILE = Path(".env")
# Never add OLLAMA_HOST or a URL here (see the module docstring).
ALLOWED_VARS = (
    API_KEY_ENV_VAR,
    MODEL_ENV_VAR,
    PROVIDER_ENV_VAR,
    OLLAMA_MODEL_ENV_VAR,
    NVD_API_KEY_ENV_VAR,
)
_MAX_ENV_FILE_BYTES = 64 * 1024
_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")


def parse_env_text(text: str) -> dict[str, str]:
    """Parse .env text into a dict. Lines that do not parse are skipped."""
    values: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = _LINE.match(line)
        if match is None:
            continue
        key, raw = match.groups()
        values[key] = _value(raw)
    return values


def _value(raw: str) -> str:
    if len(raw) >= 2 and raw[0] in "'\"":
        end = raw.find(raw[0], 1)
        if end != -1:
            return raw[1:end]
    return re.split(r"\s+#", raw, maxsplit=1)[0].strip()


def load_env_file(
    path: Path = DEFAULT_ENV_FILE, allowed: Iterable[str] = ALLOWED_VARS
) -> list[str]:
    """Set allowed variables from ``path`` when they are not already set.

    Returns the names that were set. A missing or unreadable file is not an error. Values
    are never logged.
    """
    try:
        if not path.is_file() or path.stat().st_size > _MAX_ENV_FILE_BYTES:
            return []
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        log.warning("Ignoring %s: %s", path, exc)
        return []
    values = parse_env_text(text)
    loaded = []
    for name in allowed:
        value = values.get(name, "").strip()
        if value and not os.environ.get(name, "").strip():
            os.environ[name] = value
            loaded.append(name)
    ignored = sorted(set(values) - set(allowed))
    if loaded:
        log.debug("Loaded %s from %s", ", ".join(loaded), path)
    if ignored:
        log.debug("Ignored %d other variables in %s", len(ignored), path)
    return loaded
