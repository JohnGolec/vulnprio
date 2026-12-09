"""--diff: only vulnerabilities the baseline does not have."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import respx
from typer.testing import CliRunner, Result

from tests.enrich_helpers import mock_sources
from tests.osv_helpers import mock_osv
from tests.report_helpers import ALL_PURLS, write_bom
from vulnprio.cli import EXIT_OK, EXIT_TIER1_FOUND, app
from vulnprio.diff import split_new
from vulnprio.models import Advisory, Component, Ecosystem, VulnMatch

runner = CliRunner()
LOG4J = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
XTEXT = "pkg:golang/golang.org/x/text@v0.3.6"
OLD_PURLS = [p for p in ALL_PURLS if p not in (LOG4J, XTEXT)]  # requests, lodash


def _match(name: str, version: str, vuln_id: str, *aliases: str) -> VulnMatch:
    return VulnMatch(
        component=Component(
            name=name, version=version, ecosystem=Ecosystem.NPM, purl=f"pkg:npm/{name}@{version}"
        ),
        advisory=Advisory(id=vuln_id, aliases=aliases),
    )


def test_same_vulnerability_in_a_new_version_is_not_new() -> None:
    old = [_match("a", "1.0.0", "GHSA-1", "CVE-2026-1")]
    new = [_match("a", "1.0.5", "GHSA-1", "CVE-2026-1")]
    result = split_new(new, old)
    assert (result.new, result.existing, result.resolved) == ((), 1, 0)


def test_matched_through_an_alias() -> None:
    old = [_match("a", "1.0.0", "PYSEC-9", "CVE-2026-1")]
    new = [_match("a", "1.0.0", "GHSA-1", "CVE-2026-1")]
    assert split_new(new, old).new == ()


def test_same_vulnerability_in_another_package_is_new() -> None:
    old = [_match("a", "1.0.0", "GHSA-1")]
    new = [_match("b", "1.0.0", "GHSA-1")]
    result = split_new(new, old)
    assert [m.component.name for m in result.new] == ["b"]
    assert result.resolved == 1


def test_empty_baseline_makes_everything_new() -> None:
    new = [_match("a", "1.0.0", "GHSA-1"), _match("a", "1.0.0", "GHSA-2")]
    result = split_new(new, [])
    assert (len(result.new), result.existing, result.resolved) == (2, 0, 0)


def _diff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, new: list[str], old: list[str], *args: str
) -> Result:
    monkeypatch.chdir(tmp_path)
    new_bom = write_bom(tmp_path / "new.json", new)
    old_bom = write_bom(tmp_path / "old.json", old)
    with respx.mock(assert_all_called=False) as router:
        mock_osv(router)
        mock_sources(router)
        return runner.invoke(app, ["scan", str(new_bom), "--diff", str(old_bom), "--no-llm", *args])


def test_cli_reports_only_new_findings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    result = _diff(tmp_path, monkeypatch, ALL_PURLS, OLD_PURLS, "--format", "json")
    assert result.exit_code == EXIT_TIER1_FOUND  # log4j (in KEV) is new
    data = json.loads(result.stdout)
    findings = data["top_findings"] + data["other_findings"]
    assert {f["package"] for f in findings} == {
        "org.apache.logging.log4j:log4j-core",
        "golang.org/x/text",
    }
    diff = data["summary"]["diff"]
    assert diff["baseline_file"] == "old.json"
    assert diff["new_findings"] == len(findings) == data["summary"]["total_findings"]
    assert diff["existing_findings"] > 0
    assert diff["resolved_findings"] == 0


def test_cli_exit_0_when_change_only_removes_risk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _diff(tmp_path, monkeypatch, OLD_PURLS, ALL_PURLS)
    assert result.exit_code == EXIT_OK  # log4j is in KEV, but the change removed it
    assert "No new vulnerabilities compared with the baseline." in result.stdout
    assert "- **Diff:** Compared with baseline old.json (CycloneDX" in result.stdout
    assert "0 new" in result.stdout


def test_cli_diff_html(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    result = _diff(tmp_path, monkeypatch, ALL_PURLS, OLD_PURLS, "--format", "html")
    assert "Compared with baseline old.json" in result.stdout
    assert "New findings<b>" in result.stdout
