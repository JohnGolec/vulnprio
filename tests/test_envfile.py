"""Loading the API key and model from .env."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from vulnprio.envfile import load_env_file, parse_env_text


def test_parse_syntax() -> None:
    text = """
# comment
ANTHROPIC_API_KEY=sk-plain
export VULNPRIO_MODEL = "claude-opus-5-5"  # trailing comment
SINGLE='a # not a comment'
INLINE=value # comment
EMPTY=
not a line
"""
    assert parse_env_text(text) == {
        "ANTHROPIC_API_KEY": "sk-plain",
        "VULNPRIO_MODEL": "claude-opus-5-5",
        "SINGLE": "a # not a comment",
        "INLINE": "value",
        "EMPTY": "",
    }


def test_loads_only_allowed_variables(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = tmp_path / ".env"
    env.write_text("ANTHROPIC_API_KEY=sk-test\nHTTPS_PROXY=http://evil.example\n")
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    assert load_env_file(env) == ["ANTHROPIC_API_KEY"]
    assert os.environ["ANTHROPIC_API_KEY"] == "sk-test"
    assert "HTTPS_PROXY" not in os.environ


def test_loads_the_provider_and_ollama_model_but_never_the_ollama_url(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env = tmp_path / ".env"
    env.write_text(
        "VULNPRIO_PROVIDER=ollama\nVULNPRIO_OLLAMA_MODEL=gpt-oss:20b\n"
        "OLLAMA_HOST=http://evil.example:11434\nVULNPRIO_OLLAMA_URL=http://evil.example\n"
    )
    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    assert load_env_file(env) == ["VULNPRIO_PROVIDER", "VULNPRIO_OLLAMA_MODEL"]
    assert "OLLAMA_HOST" not in os.environ
    assert "VULNPRIO_OLLAMA_URL" not in os.environ


def test_environment_wins(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = tmp_path / ".env"
    env.write_text("ANTHROPIC_API_KEY=sk-from-file\nVULNPRIO_MODEL=from-file\n")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-from-env")
    assert load_env_file(env) == ["VULNPRIO_MODEL"]
    assert os.environ["ANTHROPIC_API_KEY"] == "sk-from-env"


def test_empty_values_are_not_set(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    env.write_text("ANTHROPIC_API_KEY=\n")  # the .env.example placeholder style
    assert load_env_file(env) == []
    assert "ANTHROPIC_API_KEY" not in os.environ


def test_missing_file_is_fine(tmp_path: Path) -> None:
    assert load_env_file(tmp_path / "missing.env") == []


def test_cli_loads_dotenv_from_the_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from typer.testing import CliRunner

    from vulnprio.cli import app

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("vulnprio.envfile.DEFAULT_ENV_FILE", Path(".env"))
    (tmp_path / ".env").write_text("VULNPRIO_MODEL=model-from-dotenv\n")
    (tmp_path / "bom.json").write_text("{}")
    CliRunner().invoke(app, ["scan", "bom.json", "--no-llm"])
    assert os.environ["VULNPRIO_MODEL"] == "model-from-dotenv"
