"""The fetch_reference domain allowlist."""

from __future__ import annotations

from pathlib import Path

import pytest

from vulnprio.agent.urls import UrlPolicy
from vulnprio.config import ConfigError, load_config

POLICY = UrlPolicy()


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q",
        "https://gist.github.com/someone/abc",
        "https://www.exploit-db.com/exploits/50592",
        "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
        "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "https://GitHub.com/Owner/Repo",
        "https://github.com:443/owner/repo",
        "https://github.com./owner/repo",
    ],
)
def test_allowed(url: str) -> None:
    assert POLICY.check(url) is None


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("http://github.com/owner/repo", "only https"),
        ("ftp://github.com/x", "only https"),
        ("https://github.com.evil.example/x", "not on the allowlist"),
        ("https://evilgithub.com/x", "not on the allowlist"),
        ("https://raw.githubusercontent.com/x/y/main/poc.py", "not on the allowlist"),
        ("https://github.com@evil.example/x", "credentials"),  # really evil.example
        ("https://user:pass@github.com/x", "credentials"),
        ("https://github.com:8443/x", "default https port"),
        ("https://140.82.112.3/x", "IP addresses"),
        ("https://[::1]/x", "IP addresses"),
        ("https://g\u0456thub.com/x", "not on the allowlist"),  # Cyrillic i
        ("not a url", "only https"),
        ("https://" + "a" * 3000 + ".github.com/", "too long"),
    ],
)
def test_refused(url: str, reason: str) -> None:
    problem = POLICY.check(url)
    assert problem is not None
    assert reason in problem


def test_vendor_domains_extend_the_allowlist() -> None:
    policy = UrlPolicy(["security.example.com"])
    assert policy.check("https://security.example.com/advisory/1") is None
    assert policy.check("https://docs.security.example.com/x") is None
    assert policy.check("https://example.com/x") is not None


def test_vendor_domains_from_config(tmp_path: Path) -> None:
    path = tmp_path / "c.toml"
    path.write_text('[agent]\nvendor_domains = ["Security.Example.com."]\n')
    assert load_config(path).agent.vendor_domains == ("security.example.com",)


@pytest.mark.parametrize(
    "domain", ["*.example.com", "https://example.com", "example.com/path", "localhost", "a b.com"]
)
def test_invalid_vendor_domain_rejected(tmp_path: Path, domain: str) -> None:
    path = tmp_path / "c.toml"
    path.write_text(f'[agent]\nvendor_domains = ["{domain}"]\n')
    with pytest.raises(ConfigError, match="not a plain domain name"):
        load_config(path)
