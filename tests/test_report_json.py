from __future__ import annotations

import json
from pathlib import Path

from tests.report_helpers import fixture_report, hostile_report
from vulnprio.report.json_out import json_schema_text, render_json
from vulnprio.report.model import SCHEMA_VERSION, Report

SCHEMA_FILE = Path(__file__).resolve().parent.parent / "docs" / "report.schema.json"


def test_json_round_trips_through_the_model(tmp_path: Path) -> None:
    report = fixture_report(tmp_path)
    data = json.loads(render_json(report))
    assert data["schema_version"] == SCHEMA_VERSION
    assert Report.model_validate(data) == report


def test_json_carries_the_report_data(tmp_path: Path) -> None:
    data = json.loads(render_json(fixture_report(tmp_path, top=3)))
    assert [t["count"] for t in data["summary"]["tiers"]] == [2, 3, 3, 12]
    assert data["summary"]["tier1_check_complete"] is True
    assert len(data["top_findings"]) == 3
    assert len(data["other_findings"]) == 17
    first = data["top_findings"][0]
    assert first["cve_id"] == "CVE-2021-44228"
    assert first["kev"] is True
    assert first["kev_ransomware_use"] is True
    assert first["fixed_version"] == "2.15.0"
    assert first["rule"] == "kev"
    assert first["explanation"]["source"] == "template"
    assert data["other_findings"][0]["explanation"] is None


def test_go_fixed_versions_keep_the_v_prefix(tmp_path: Path) -> None:
    data = json.loads(render_json(fixture_report(tmp_path)))
    go = [f for f in data["top_findings"] + data["other_findings"] if f["ecosystem"] == "Go"]
    assert go
    assert all(f["fixed_version"].startswith("v") for f in go)


def test_hostile_text_is_preserved_as_data() -> None:
    """JSON consumers get the raw text; JSON encoding itself makes it inert."""
    data = json.loads(render_json(hostile_report()))
    assert data["top_findings"][0]["summary"].startswith("<script>")


def test_published_schema_is_current() -> None:
    """docs/report.schema.json documents the format; regenerate with `vulnprio schema`."""
    assert SCHEMA_FILE.read_text() == json_schema_text()
