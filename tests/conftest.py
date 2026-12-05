"""Shared fixtures. Tests must never touch the network."""

from __future__ import annotations

import socket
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
    """Keep the developer's real API key and model choice out of tests."""
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("VULNPRIO_MODEL", raising=False)
