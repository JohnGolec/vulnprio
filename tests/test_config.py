from __future__ import annotations

from pathlib import Path

import pytest

from vulnprio.config import (
    DEFAULT_MODEL,
    AgentConfig,
    Config,
    ConfigError,
    OllamaConfig,
    Provider,
    agent_config_for,
    check_ollama_url,
    load_config,
    model_id,
    resolve_agent_model,
    resolve_provider,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_defaults_without_file() -> None:
    config = load_config(None)
    assert config.scoring.epss_probability_threshold == 0.10
    assert config.scoring.epss_percentile_threshold == 0.95
    assert config.scoring.cvss_threshold == 7.0
    assert config.input.max_file_bytes == 50 * 1024 * 1024


def test_shipped_config_matches_builtin_defaults() -> None:
    """config.toml documents the defaults, so it must not drift from the code."""
    assert load_config(REPO_ROOT / "config.toml") == Config()


def test_partial_override(tmp_path: Path) -> None:
    path = tmp_path / "c.toml"
    path.write_text("[scoring]\ncvss_threshold = 9.0\n")
    config = load_config(path)
    assert config.scoring.cvss_threshold == 9.0
    assert config.scoring.epss_probability_threshold == 0.10  # untouched default


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("[scoring]\ncvss_threshold = 11.0\n", "Invalid config"),
        ("[scoring]\nepss_percentle_threshold = 0.9\n", "Invalid config"),  # typo
        ("[unknown]\nx = 1\n", "Invalid config"),
        ("[scoring\n", "not valid TOML"),
    ],
)
def test_invalid_config_rejected(tmp_path: Path, content: str, message: str) -> None:
    path = tmp_path / "c.toml"
    path.write_text(content)
    with pytest.raises(ConfigError, match=message):
        load_config(path)


def test_missing_config_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "nope.toml")


def test_model_id_default_and_override(monkeypatch: pytest.MonkeyPatch) -> None:
    assert model_id() == DEFAULT_MODEL
    monkeypatch.setenv("VULNPRIO_MODEL", "claude-sonnet-5-5")
    assert model_id() == "claude-sonnet-5-5"


# --- [ollama] and the agent provider ---------------------------------------------------------


def test_ollama_defaults() -> None:
    ollama = Config().ollama
    assert ollama.base_url == "http://127.0.0.1:11434"
    assert ollama.allow_remote is False
    assert (ollama.num_ctx, ollama.max_output_tokens) == (32768, 4096)
    assert (ollama.temperature, ollama.seed, ollama.think) == (0.0, 42, None)
    assert ollama.request_timeout_seconds == 300
    assert (ollama.finding_timeout_seconds, ollama.concurrency) == (600, 1)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("true", True),
        ("false", False),
        ('"low"', "low"),
        ('"medium"', "medium"),
        ('"high"', "high"),
    ],
)
def test_ollama_think_values(tmp_path: Path, value: str, expected: bool | str) -> None:
    path = tmp_path / "c.toml"
    path.write_text(f"[ollama]\nthink = {value}\n")
    assert load_config(path).ollama.think == expected


@pytest.mark.parametrize("value", ['"off"', '"true"', "1", '"max"'])
def test_ollama_bad_think_values(tmp_path: Path, value: str) -> None:
    path = tmp_path / "c.toml"
    path.write_text(f"[ollama]\nthink = {value}\n")
    with pytest.raises(ConfigError, match="Invalid config"):
        load_config(path)


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://127.0.0.1:11434", "http://127.0.0.1:11434"),
        ("http://localhost:11434/", "http://localhost:11434"),
        ("https://LOCALHOST", "https://localhost"),
        ("http://[::1]:11434", "http://[::1]:11434"),
    ],
)
def test_local_ollama_urls(url: str, expected: str) -> None:
    assert check_ollama_url(url, allow_remote=False) == expected


@pytest.mark.parametrize(
    ("url", "message"),
    [
        ("ftp://127.0.0.1:11434", "http:// or https://"),
        ("127.0.0.1:11434", "http:// or https://"),
        ("http://user:secret@127.0.0.1:11434", "credentials"),
        ("http://user@127.0.0.1:11434", "credentials"),
        ("http://127.0.0.1:11434/api", "path"),
        ("http://127.0.0.1:11434?x=1", "query"),
        ("http://127.0.0.1:11434#frag", "query or fragment"),
        ("http://127.0.0.1:99999", "port"),
        ("http://127.0.0.1 :11434", "query or fragment"),
        ("http://127.0.0.1\\@evil.example", "query or fragment"),
        ("http://", "no host"),
        ("http://gpu-box.lan:11434", "must be on this machine"),
        ("http://127.0.0.1.evil.example:11434", "must be on this machine"),
        ("http://localhost@evil.example", "credentials"),
        ("http://10.0.0.5:11434", "must be on this machine"),
    ],
)
def test_bad_ollama_urls(url: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        check_ollama_url(url, allow_remote=False)


def test_remote_ollama_url_needs_allow_remote(tmp_path: Path) -> None:
    path = tmp_path / "c.toml"
    path.write_text('[ollama]\nbase_url = "http://gpu-box.lan:11434"\n')
    with pytest.raises(ConfigError, match="must be on this machine"):
        load_config(path)
    path.write_text('[ollama]\nbase_url = "http://gpu-box.lan:11434"\nallow_remote = true\n')
    assert load_config(path).ollama.base_url == "http://gpu-box.lan:11434"
    with pytest.raises(ValueError, match="credentials"):
        OllamaConfig(base_url="http://u:p@gpu-box.lan", allow_remote=True)


def test_provider_priority(monkeypatch: pytest.MonkeyPatch) -> None:
    assert resolve_provider() is Provider.ANTHROPIC
    monkeypatch.setenv("VULNPRIO_PROVIDER", "Ollama")
    assert resolve_provider() is Provider.OLLAMA
    assert resolve_provider(Provider.ANTHROPIC) is Provider.ANTHROPIC  # the option wins
    monkeypatch.setenv("VULNPRIO_PROVIDER", "openai")
    with pytest.raises(ConfigError, match="VULNPRIO_PROVIDER must be one of: anthropic, ollama"):
        resolve_provider()


def test_claude_agent_model_priority(monkeypatch: pytest.MonkeyPatch) -> None:
    assert resolve_agent_model(Provider.ANTHROPIC) == DEFAULT_MODEL
    monkeypatch.setenv("VULNPRIO_MODEL", "claude-sonnet-5-5")
    monkeypatch.setenv("VULNPRIO_OLLAMA_MODEL", "gpt-oss:20b")  # never used for Claude
    assert resolve_agent_model(Provider.ANTHROPIC) == "claude-sonnet-5-5"
    assert resolve_agent_model(Provider.ANTHROPIC, "claude-haiku-5-5") == "claude-haiku-5-5"


def test_ollama_agent_model_priority(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VULNPRIO_MODEL", "claude-opus-5-5")  # never used for Ollama
    monkeypatch.setenv("VULNPRIO_OLLAMA_MODEL", "qwen3.5:9b")
    assert resolve_agent_model(Provider.OLLAMA) == "qwen3.5:9b"
    assert resolve_agent_model(Provider.OLLAMA, "gpt-oss:20b") == "gpt-oss:20b"


def test_ollama_needs_a_model(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VULNPRIO_MODEL", "claude-opus-5-5")  # no fallback to the Claude id
    with pytest.raises(ConfigError, match="--provider ollama needs a model"):
        resolve_agent_model(Provider.OLLAMA)
    with pytest.raises(ConfigError, match="not a valid Ollama model name: a\\?b"):
        resolve_agent_model(Provider.OLLAMA, "a\x1bb")


def test_agent_config_for_ollama() -> None:
    config = Config()
    assert agent_config_for(config, Provider.ANTHROPIC) is config.agent
    ollama = agent_config_for(config, Provider.OLLAMA)
    assert (ollama.timeout_seconds, ollama.concurrency) == (600, 1)
    assert ollama.max_steps == config.agent.max_steps  # everything else is [agent]
    slow = Config(
        agent=AgentConfig(max_steps=4),
        ollama=OllamaConfig(finding_timeout_seconds=1800, concurrency=2),
    )
    effective = agent_config_for(slow, Provider.OLLAMA)
    assert (effective.timeout_seconds, effective.concurrency, effective.max_steps) == (1800, 2, 4)
