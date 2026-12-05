from __future__ import annotations

from pathlib import Path

import pytest

from vulnprio.config import DEFAULT_MODEL, Config, ConfigError, load_config, model_id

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
