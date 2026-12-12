"""The domain allowlist for fetch_reference.

A URL is allowed only when it is https on the default port, carries no credentials, names
a host by DNS name (not an IP address) and that host is an allowlisted domain or one of
its subdomains. Hosts are compared in their ASCII (IDNA) form, so look-alike Unicode
domains do not match.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable

import httpx

DEFAULT_DOMAINS = ("github.com", "exploit-db.com", "nvd.nist.gov", "cisa.gov")
MAX_URL_CHARS = 2048


class UrlPolicy:
    def __init__(self, extra_domains: Iterable[str] = ()) -> None:
        domains = {d.strip().lower().rstrip(".") for d in (*DEFAULT_DOMAINS, *extra_domains)}
        self.domains = tuple(sorted(d for d in domains if d))

    def check(self, url: str) -> str | None:
        """Why ``url`` may not be fetched, or None when it may."""
        if len(url) > MAX_URL_CHARS:
            return "URL is too long"
        try:
            parsed = httpx.URL(url)
        except (httpx.InvalidURL, ValueError, TypeError):
            return "not a valid URL"
        if parsed.scheme != "https":
            return "only https URLs are allowed"
        if parsed.userinfo:
            return "URLs with credentials are not allowed"
        if parsed.port not in (None, 443):
            return "only the default https port is allowed"
        host = host_of(parsed)
        if not host:
            return "URL has no host"
        if _is_ip(host):
            return "IP addresses are not allowed"
        if not self.allows_host(host):
            return f"domain {host} is not on the allowlist"
        return None

    def allows_host(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        return any(host == d or host.endswith("." + d) for d in self.domains)


def host_of(url: httpx.URL) -> str:
    """The host in ASCII form (punycode for internationalized names), lowercase."""
    return url.raw_host.decode("ascii", errors="replace").lower().rstrip(".")


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True
