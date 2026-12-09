"""The HTTP API (vulnprio serve)."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
import respx

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from tests.enrich_helpers import mock_sources
from tests.osv_helpers import mock_osv
from tests.report_helpers import ALL_PURLS
from vulnprio.api import create_app
from vulnprio.config import CacheConfig, Config, InputConfig
from vulnprio.report.model import SCHEMA_VERSION


def _bom(purls: list[str]) -> bytes:
    return json.dumps(
        {"bomFormat": "CycloneDX", "components": [{"purl": p} for p in purls]}
    ).encode()


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    config = Config(cache=CacheConfig(dir=tmp_path / "cache"), input=InputConfig(max_file_mb=0.01))
    with respx.mock(assert_all_called=False) as router:
        mock_osv(router)
        mock_sources(router)
        yield TestClient(create_app(config))


def test_healthz(client: TestClient) -> None:
    assert client.get("/healthz").json() == {"status": "ok"}


def test_scan_returns_the_json_report(client: TestClient) -> None:
    response = client.post("/scan?filename=app.cdx.json&top=3", content=_bom(ALL_PURLS))
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/json"
    assert response.headers["x-vulnprio-exit-code"] == "1"  # log4j is in KEV
    report = response.json()
    assert report["schema_version"] == SCHEMA_VERSION
    assert report["summary"]["input_file"] == "app.cdx.json"
    assert len(report["top_findings"]) == 3
    assert report["summary"]["explanations"]["llm_enabled"] is False


def test_llm_is_opt_in_and_needs_a_key(client: TestClient) -> None:
    response = client.post("/scan?llm=true&top=1", content=_bom(ALL_PURLS))
    note = response.json()["top_findings"][0]["explanation"]["note"]
    assert note == "ANTHROPIC_API_KEY is not set"


def test_requirements_detected_by_filename(client: TestClient) -> None:
    response = client.post("/scan?filename=requirements.txt", content=b"requests==2.25.0\n")
    assert response.status_code == 200
    assert response.json()["summary"]["input_format"] == "requirements.txt"
    assert response.headers["x-vulnprio-exit-code"] == "0"


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (b"{}", "Unrecognized JSON"),
        (b"", "is empty"),
        (b"\x00\x01", "binary"),
        (b"\xff\xfe{", "UTF-8"),
        (b"not json", "not valid JSON"),
    ],
)
def test_bad_input_is_422(client: TestClient, body: bytes, message: str) -> None:
    response = client.post("/scan", content=body)
    assert response.status_code == 422
    assert message in response.json()["detail"]


def test_upload_over_the_limit_is_413(client: TestClient) -> None:
    response = client.post("/scan", content=b" " * 20_000)  # limit is 0.01 MB
    assert response.status_code == 413


@pytest.mark.parametrize("name", ["../etc/passwd", "a/b.json", ".env", "x" * 300, "<b>.json"])
def test_unsafe_filenames_rejected(client: TestClient, name: str) -> None:
    response = client.post("/scan", params={"filename": name}, content=_bom(ALL_PURLS))
    assert response.status_code == 422


def test_top_is_bounded(client: TestClient) -> None:
    assert client.post("/scan?top=0", content=_bom(ALL_PURLS)).status_code == 422
    assert client.post("/scan?top=101", content=_bom(ALL_PURLS)).status_code == 422
