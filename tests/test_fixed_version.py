"""Fixed-version extraction from OSV affected ranges."""

from __future__ import annotations

from typing import Any

import pytest

from tests.osv_helpers import component, load_vuln
from vulnprio.models import Ecosystem
from vulnprio.sources.osv import OsvRecord, fixed_version

LOG4J = "org.apache.logging.log4j:log4j-core"


def _record(ranges: list[dict[str, Any]], name: str = "pkg", ecosystem: str = "npm") -> OsvRecord:
    return OsvRecord.model_validate(
        {
            "id": "TEST-1",
            "affected": [{"package": {"name": name, "ecosystem": ecosystem}, "ranges": ranges}],
        }
    )


@pytest.mark.parametrize(
    ("installed", "expected"),
    [
        ("2.14.1", "2.15.0"),  # range 2.13.0 .. 2.15.0
        ("2.10.0", "2.12.2"),  # range 2.4 .. 2.12.2
        ("2.0-rc1", "2.3.1"),  # range 2.0-beta9 .. 2.3.1
    ],
)
def test_log4shell_picks_the_range_holding_the_installed_version(
    installed: str, expected: str
) -> None:
    record = OsvRecord.model_validate(load_vuln("GHSA-jfh8-c2jp-5v3q"))
    assert fixed_version(record, component(LOG4J, installed, Ecosystem.MAVEN)) == expected


def test_git_ranges_are_ignored() -> None:
    record = OsvRecord.model_validate(load_vuln("PYSEC-2023-74"))  # has a commit-hash range
    assert fixed_version(record, component("requests", "2.25.0", Ecosystem.PYPI)) == "2.31.0"


def test_go_installed_v_prefix_matches_unprefixed_ranges() -> None:
    record = OsvRecord.model_validate(load_vuln("GO-2021-0113"))
    assert fixed_version(record, component("golang.org/x/text", "v0.3.6", Ecosystem.GO)) == "0.3.7"


def test_pypi_names_compared_normalized() -> None:
    record = _record([{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}],
                     name="Foo_Bar", ecosystem="PyPI")  # fmt: skip
    assert fixed_version(record, component("foo-bar", "1.0", Ecosystem.PYPI)) == "2.0"


def test_lowest_fix_in_range_when_several_fixed_events() -> None:
    events = [{"introduced": "1.0.0"}, {"fixed": "1.0.2"}, {"introduced": "3.0.0"},
              {"fixed": "3.2.5"}]  # fmt: skip
    record = _record([{"type": "SEMVER", "events": events}])
    assert fixed_version(record, component("pkg", "1.0.1", Ecosystem.NPM)) == "1.0.2"
    assert fixed_version(record, component("pkg", "3.1.0", Ecosystem.NPM)) == "3.2.5"


def test_last_affected_means_no_fix_available() -> None:
    record = _record(
        [{"type": "SEMVER", "events": [{"introduced": "0"}, {"last_affected": "2.0.0"}]}]
    )
    assert fixed_version(record, component("pkg", "1.5.0", Ecosystem.NPM)) is None


def test_versions_list_only_means_no_fix_available() -> None:
    record = OsvRecord.model_validate(
        {
            "id": "TEST-2",
            "affected": [{"package": {"name": "pkg", "ecosystem": "npm"}, "versions": ["1.0.0"]}],
        }
    )
    assert fixed_version(record, component("pkg", "1.0.0", Ecosystem.NPM)) is None


def test_falls_back_to_lowest_fix_above_installed() -> None:
    """OSV says the version is affected (e.g. via the versions list) but no range shows it."""
    record = _record(
        [
            {"type": "SEMVER", "events": [{"introduced": "2.0.0"}, {"fixed": "2.5.0"}]},
            {"type": "SEMVER", "events": [{"introduced": "3.0.0"}, {"fixed": "3.1.0"}]},
        ]
    )
    assert fixed_version(record, component("pkg", "1.0.0", Ecosystem.NPM)) == "2.5.0"


def test_limit_events_bound_the_range() -> None:
    events = [{"introduced": "0"}, {"fixed": "1.5.0"}, {"limit": "1.2.0"}]
    record = _record([{"type": "SEMVER", "events": events}])
    assert fixed_version(record, component("pkg", "1.0.0", Ecosystem.NPM)) == "1.5.0"
    # 1.3.0 is beyond the limit, so not in range; the fallback still finds the fix above.
    assert fixed_version(record, component("pkg", "1.3.0", Ecosystem.NPM)) == "1.5.0"


def test_unparseable_installed_version_gives_none() -> None:
    record = _record([{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}])
    assert fixed_version(record, component("pkg", "not-semver", Ecosystem.NPM)) is None


def test_other_packages_in_the_record_are_ignored() -> None:
    record = OsvRecord.model_validate(load_vuln("GHSA-29mw-wpgm-hmr9"))  # lodash and lodash-es
    assert fixed_version(record, component("lodash", "4.17.20", Ecosystem.NPM)) == "4.17.21"
    assert fixed_version(record, component("not-lodash", "4.17.20", Ecosystem.NPM)) is None
