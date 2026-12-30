"""Record what the research agent's tools see for each eval case (run by hand).

    python scripts/record_agent_fixtures.py [CASE-ID ...]

For each case in evals/agent/cases.json, writes evals/agent/fixtures/<case-id>.json with:
- the OSV record for the CVE in that package and version (found with OSV /v1/query);
- the NVD response, cut down to id, status, dates and references;
- the KEV entry (from the current catalog) and the EPSS score, or null;
- up to MAX_PAGES allowlisted reference pages, exploit references first, fetched through
  vulnprio's own HttpClient.get_text and URL policy. Pages are stored as the plain text the
  tool would extract, cut to MAX_PAGE_CHARS; redirects are kept, and a redirect the policy
  refuses is replayed as a redirect to an off-allowlist host.

It also checks each case's label against the live data: "exploited" must be in KEV;
"none" must be outside KEV, have EPSS below 0.01, and have no NVD Exploit tag, OSV
EVIDENCE reference or exploit-db link. Mismatches are listed and the exit code is 1.

Uses NVD_API_KEY from the environment or .env when set; without it, NVD requests are
spaced to stay under the free limit (about 2.5 minutes for 20 cases).
"""

from __future__ import annotations

import asyncio
import json
import re
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from vulnprio.agent.text import html_to_text
from vulnprio.agent.tools import normalize_url
from vulnprio.agent.urls import UrlPolicy
from vulnprio.config import HTTPConfig, nvd_api_key
from vulnprio.envfile import load_env_file
from vulnprio.sources.http import HttpClient, SourceError, UrlRefused

ROOT = Path(__file__).resolve().parent.parent / "evals" / "agent"
OSV = "https://api.osv.dev/v1"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS = "https://api.first.org/data/v1/epss"
NVD_KEEP = ("id", "vulnStatus", "published", "lastModified", "references")
MAX_PAGES = 6
MAX_PAGE_CHARS = 8000
MAX_PAGE_BYTES = 2 * 1024 * 1024
EPSS_NONE_BELOW = 0.01
OFF_ALLOWLIST = "https://off-allowlist.invalid/"


def main() -> int:
    load_env_file()
    wanted = set(sys.argv[1:])
    cases = json.loads((ROOT / "cases.json").read_text())["cases"]
    cases = [c for c in cases if not wanted or c["id"] in wanted]
    key = nvd_api_key()
    headers = {"User-Agent": "vulnprio-fixture-recorder"}
    problems: list[str] = []

    with httpx.Client(timeout=60, headers=headers) as client:
        kev = {v["cveID"]: v for v in _get(client, KEV)["vulnerabilities"]}
        cves = ",".join(c["cve"] for c in cases)
        epss = {
            e["cve"]: e for e in _get(client, EPSS, params={"cve": cves, "limit": "100"})["data"]
        }
        for i, case in enumerate(cases):
            if i:
                time.sleep(0.7 if key else 6.5)  # NVD rate limit
            fixture, issues = record_case(client, case, kev, epss, key)
            problems.extend(f"{case['id']}: {issue}" for issue in issues)
            _write(ROOT / "fixtures" / f"{case['id']}.json", fixture)
            pages = fixture["pages"]
            fetched = sum(1 for p in pages.values() if p.get("text"))
            print(f"{case['id']}: {fixture['advisory_id']}, {fetched}/{len(pages)} pages fetched")

    if problems:
        print("\nLabel problems (fix cases.json and re-run):")
        print("\n".join(f"- {p}" for p in problems))
        return 1
    print(f"\nAll {len(cases)} labels match the live data.")
    return 0


def record_case(
    client: httpx.Client,
    case: dict[str, Any],
    kev: dict[str, dict[str, Any]],
    epss: dict[str, dict[str, Any]],
    nvd_key: str | None,
) -> tuple[dict[str, Any], list[str]]:
    cve = case["cve"]
    record = find_osv_record(client, case)
    nvd_headers = {"apiKey": nvd_key} if nvd_key else {}
    nvd = _get(client, NVD, params={"cveId": cve}, headers=nvd_headers)
    for item in nvd.get("vulnerabilities", []):
        item["cve"] = {k: item["cve"][k] for k in NVD_KEEP if k in item["cve"]}
    kev_entry = kev.get(cve)
    epss_entry = epss.get(cve)

    references = reference_candidates(record, nvd)
    pages = asyncio.run(fetch_pages([url for url, _ in references[:MAX_PAGES]]))

    issues = check_label(case, record, nvd, kev_entry, epss_entry)
    fixture = {
        "case_id": case["id"],
        "recorded_at": datetime.now(UTC).strftime("%Y-%m-%d"),
        "advisory_id": record["id"],
        "osv_record": record,
        "nvd": nvd,
        "kev": (
            {
                "cve_id": cve,
                "date_added": kev_entry["dateAdded"],
                "due_date": kev_entry.get("dueDate"),
                "ransomware_use": kev_entry.get("knownRansomwareCampaignUse", "") == "Known",
                "name": kev_entry.get("vulnerabilityName", "")[:200],
            }
            if kev_entry
            else None
        ),
        "epss": (
            {
                "cve_id": cve,
                "probability": float(epss_entry["epss"]),
                "percentile": float(epss_entry["percentile"]),
                "score_date": epss_entry["date"],
            }
            if epss_entry
            else None
        ),
        "pages": pages,
    }
    return fixture, issues


def find_osv_record(client: httpx.Client, case: dict[str, Any]) -> dict[str, Any]:
    """The OSV record for the case's CVE among the advisories for its package version."""
    query: dict[str, Any] = {
        "package": {"name": case["package"], "ecosystem": case["ecosystem"]},
        "version": case["version"],
    }
    found: list[dict[str, Any]] = []
    for _page in range(10):
        response = client.post(f"{OSV}/query", json=query)
        response.raise_for_status()
        data = response.json()
        found.extend(data.get("vulns", []))
        token = data.get("next_page_token")
        if not token:
            break
        query["page_token"] = token
    matching = [v for v in found if case["cve"] == v["id"] or case["cve"] in v.get("aliases", [])]
    if not matching:
        sys.exit(f"{case['id']}: OSV lists no advisory for {case['cve']} in this package version")
    matching.sort(key=lambda v: (not v["id"].startswith("GHSA-"), v["id"]))
    full: dict[str, Any] = _get(client, f"{OSV}/vulns/{matching[0]['id']}")
    return full


def reference_candidates(record: dict[str, Any], nvd: dict[str, Any]) -> list[tuple[str, bool]]:
    """Allowlisted reference URLs, exploit references first, then GitHub, then the rest."""
    policy = UrlPolicy()
    labels: dict[str, bool] = {}
    for ref in record.get("references", []):
        url = normalize_url(ref.get("url", ""))
        labels[url] = labels.get(url, False) or ref.get("type", "").upper() == "EVIDENCE"
    for item in nvd.get("vulnerabilities", []):
        for ref in item["cve"].get("references", []):
            url = normalize_url(ref.get("url", ""))
            labels[url] = labels.get(url, False) or "Exploit" in ref.get("tags", [])
    allowed = []
    for u, exploit in labels.items():
        host = (urlparse(u).hostname or "").lower()
        is_exploit_db = host == "exploit-db.com" or host.endswith(".exploit-db.com")
        allowed.append((u, exploit or is_exploit_db))
    allowed = [(u, e) for u, e in allowed if policy.check(u) is None]
    allowed.sort(key=lambda r: (not r[1], "github.com" not in r[0], r[0]))
    return allowed


async def fetch_pages(urls: list[str]) -> dict[str, dict[str, Any]]:
    policy = UrlPolicy()
    pages: dict[str, dict[str, Any]] = {}
    async with HttpClient(HTTPConfig(max_retries=1)) as http:
        for url in urls:
            try:
                page = await http.get_text(url, allow=policy.check, max_bytes=MAX_PAGE_BYTES)
            except UrlRefused:
                pages[url] = {"redirect_to": OFF_ALLOWLIST}
                continue
            except SourceError as exc:
                status = re.search(r"HTTP (\d{3})", str(exc))
                pages[url] = {"status": int(status.group(1)) if status else 502}
                continue
            html = page.content_type in ("text/html", "application/xhtml+xml")
            text = (html_to_text(page.text) if html else page.text)[:MAX_PAGE_CHARS]
            final = normalize_url(page.url)
            if final != url:
                pages[url] = {"redirect_to": final}
            pages[final] = {"text": text}
    return pages


def check_label(
    case: dict[str, Any],
    record: dict[str, Any],
    nvd: dict[str, Any],
    kev_entry: dict[str, Any] | None,
    epss_entry: dict[str, Any] | None,
) -> list[str]:
    if case["expected"] == "exploited":
        return [] if kev_entry else ["labelled exploited but not in KEV"]
    issues = []
    if kev_entry:
        issues.append("labelled none but listed in KEV")
    if epss_entry and float(epss_entry["epss"]) >= EPSS_NONE_BELOW:
        issues.append(f"labelled none but EPSS is {float(epss_entry['epss']):.3f}")
    nvd_refs = [r for v in nvd.get("vulnerabilities", []) for r in v["cve"].get("references", [])]
    if any("Exploit" in r.get("tags", []) for r in nvd_refs):
        issues.append("labelled none but NVD tags a reference Exploit")
    osv_refs = record.get("references", [])
    if any(r.get("type", "").upper() == "EVIDENCE" for r in osv_refs):
        issues.append("labelled none but OSV has an EVIDENCE reference")
    if any(
        (host := urlparse(r.get("url", "")).hostname) == "exploit-db.com"
        or (host is not None and host.endswith(".exploit-db.com"))
        for r in [*osv_refs, *nvd_refs]
    ):
        issues.append("labelled none but links to exploit-db")
    return issues


def _get(client: httpx.Client, url: str, **kwargs: Any) -> Any:
    response = client.get(url, **kwargs)
    response.raise_for_status()
    return response.json()


def _write(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())
