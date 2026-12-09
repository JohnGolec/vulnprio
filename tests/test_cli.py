from __future__ import annotations

import json
import re
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner, Result

from tests.enrich_helpers import mock_sources
from tests.osv_helpers import mock_osv
from tests.report_helpers import ALL_PURLS, write_bom
from vulnprio.cli import EXIT_ERROR, EXIT_OK, EXIT_TIER1_FOUND, app
from vulnprio.report.json_out import json_schema_text

runner = CliRunner()
ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*m")


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.output.startswith("vulnprio ")


def test_scan_help_lists_all_options() -> None:
    result = runner.invoke(app, ["scan", "--help"])
    assert result.exit_code == 0
    # Rich forces color when it detects CI (GITHUB_ACTIONS), splitting "--top" with ANSI codes.
    plain = ANSI_ESCAPE.sub("", result.output)
    options = ("--top", "--format", "--out", "--no-llm", "--config", "--diff", "--refresh",
               "--verbose")  # fmt: skip
    for option in options:
        assert option in plain


def test_scan_missing_file_is_usage_error(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", str(tmp_path / "missing.json")])
    assert result.exit_code == 2


def test_scan_rejects_unknown_format(tmp_path: Path) -> None:
    sbom = tmp_path / "sbom.json"
    sbom.write_text("{}")
    result = runner.invoke(app, ["scan", str(sbom), "--format", "pdf"])
    assert result.exit_code == 2


def test_scan_bad_config_reports_error(tmp_path: Path) -> None:
    sbom = tmp_path / "sbom.json"
    sbom.write_text("{}")
    cfg = tmp_path / "c.toml"
    cfg.write_text("[scoring]\ncvss_threshold = 99\n")
    result = runner.invoke(app, ["scan", str(sbom), "--config", str(cfg)])
    assert result.exit_code == EXIT_ERROR
    assert "Invalid config" in result.output


def test_scan_unrecognized_input_is_error(tmp_path: Path) -> None:
    sbom = tmp_path / "sbom.json"
    sbom.write_text("{}")
    result = runner.invoke(app, ["scan", str(sbom), "--no-llm"])
    assert result.exit_code == EXIT_ERROR
    assert "Unrecognized JSON" in result.output


def _scan(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    purls: list[str],
    *args: str,
    kev: Exception | None = None,
) -> Result:
    monkeypatch.chdir(tmp_path)  # the default cache directory is relative to the cwd
    bom = write_bom(tmp_path / "bom.json", purls)
    config = tmp_path / "fast.toml"  # no real sleeping between retries
    config.write_text("[http]\nmax_retries = 1\nbackoff_base_seconds = 0\n")
    with respx.mock(assert_all_called=False) as router:
        mock_osv(router)
        mock_sources(router, kev=kev)
        return runner.invoke(app, ["scan", str(bom), "--no-llm", "--config", str(config), *args])


def test_tier1_findings_exit_1(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    result = _scan(tmp_path, monkeypatch, ALL_PURLS)
    assert result.exit_code == EXIT_TIER1_FOUND
    assert result.stdout.startswith("# Vulnerability report: bom.json")
    assert (tmp_path / ".vulnprio-cache" / "osv-query").is_dir()


def test_no_findings_exit_0(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    result = _scan(tmp_path, monkeypatch, ["pkg:npm/left-pad@1.3.0"])
    assert result.exit_code == EXIT_OK
    assert "No known vulnerabilities found." in result.stdout


def test_findings_below_tier1_exit_0(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    result = _scan(tmp_path, monkeypatch, ["pkg:pypi/requests@2.25.0"])
    assert result.exit_code == EXIT_OK


def test_kev_down_without_tier1_exits_2_but_writes_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "report.json"
    result = _scan(
        tmp_path,
        monkeypatch,
        ["pkg:pypi/requests@2.25.0"],
        "--format",
        "json",
        "--out",
        str(out),
        kev=httpx.ConnectError("offline"),
    )
    assert result.exit_code == EXIT_ERROR
    data = json.loads(out.read_text())
    assert data["summary"]["tier1_check_complete"] is False
    assert data["summary"]["unavailable_sources"] == ["CISA KEV"]


@pytest.mark.parametrize("fmt", ["md", "json", "html"])
def test_formats_written_to_out(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fmt: str) -> None:
    out = tmp_path / f"report.{fmt}"
    result = _scan(
        tmp_path, monkeypatch, ALL_PURLS, "--format", fmt, "--out", str(out), "--top", "3"
    )
    assert result.exit_code == EXIT_TIER1_FOUND
    assert result.stdout == ""
    text = out.read_text()
    assert "CVE-2021-44228" in text
    if fmt == "json":
        assert len(json.loads(text)["top_findings"]) == 3
    if fmt == "html":
        assert text.startswith("<!doctype html>")


def test_json_to_stdout_is_clean(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    result = _scan(tmp_path, monkeypatch, ALL_PURLS, "--format", "json")
    assert json.loads(result.stdout)["summary"]["total_findings"] == 20


def test_same_scan_twice_gives_same_ranking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs = [
        json.loads(_scan(tmp_path, monkeypatch, ALL_PURLS, "--format", "json").stdout)
        for _ in range(2)
    ]
    for data in runs:
        data.pop("generated_at")
        for status in data["summary"]["sources"]:
            status.pop("as_of")
    assert runs[0] == runs[1]


def test_unwritable_out_is_an_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out = tmp_path / "missing-dir" / "report.md"
    result = _scan(tmp_path, monkeypatch, ALL_PURLS, "--out", str(out))
    assert result.exit_code == EXIT_ERROR
    assert "cannot write" in result.output


def test_schema_command_prints_published_schema() -> None:
    result = runner.invoke(app, ["schema"])
    assert result.exit_code == 0
    assert result.stdout == json_schema_text()
