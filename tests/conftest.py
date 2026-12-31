"""Shared fixtures. Tests must never touch the network."""

from __future__ import annotations

import socket
from pathlib import Path
from typing import Any

import pytest


@pytest.fixture(autouse=True)
def _block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail any test that opens a real network connection.

    respx intercepts httpx at the transport layer, so mocked calls never reach this.
    """

    def guard(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("Network access is disabled in tests; mock it with respx.")

    monkeypatch.setattr(socket.socket, "connect", guard)
    monkeypatch.setattr(socket, "create_connection", guard)
    monkeypatch.setattr(socket, "getaddrinfo", guard)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the developer's real API keys and model choice out of tests."""
    names = (
        "ANTHROPIC_API_KEY",
        "VULNPRIO_MODEL",
        "VULNPRIO_PROVIDER",
        "VULNPRIO_OLLAMA_MODEL",
        "NVD_API_KEY",
    )
    for name in names:
        # setenv first so teardown restores the original state even if a test (or the
        # .env loader) sets the variable later; delenv alone records nothing when unset.
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name)


@pytest.fixture(autouse=True)
def _no_env_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """The repository's own .env (with a real key) must never load into a test run."""
    monkeypatch.setattr("vulnprio.envfile.DEFAULT_ENV_FILE", tmp_path / "no.env")
