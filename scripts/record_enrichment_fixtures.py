"""Record real EPSS and CISA KEV responses as test fixtures (run by hand).

    python scripts/record_enrichment_fixtures.py

Uses the CVE ids found in tests/fixtures/osv/vulns/. Writes:
- tests/fixtures/epss/epss.json: the EPSS API response for those CVEs.
- tests/fixtures/kev/kev-subset.json: the real KEV feed with ``vulnerabilities`` cut
  down to the fixture CVEs plus the 5 newest entries, to keep the repo small.
  ``count`` is set to the subset size.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent / "tests" / "fixtures"
EPSS = "https://api.first.org/data/v1/epss"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def main() -> None:
    cves: set[str] = set()
    for path in (ROOT / "osv" / "vulns").glob("*.json"):
        record = json.loads(path.read_text())
        cves.update(i for i in [record["id"], *record.get("aliases", [])] if CVE.match(i))
    wanted = sorted(cves)

    with httpx.Client(timeout=60, headers={"User-Agent": "vulnprio-fixture-recorder"}) as client:
        epss = client.get(EPSS, params={"cve": ",".join(wanted), "limit": "100"})
        epss.raise_for_status()
        _write(ROOT / "epss" / "epss.json", {"request": wanted, "response": epss.json()})

        kev = client.get(KEV)
        kev.raise_for_status()
        feed = kev.json()
        newest = sorted(feed["vulnerabilities"], key=lambda v: v["dateAdded"])[-5:]
        keep = [v for v in feed["vulnerabilities"] if v["cveID"] in cves or v in newest]
        feed["vulnerabilities"] = keep
        feed["count"] = len(keep)
        _write(ROOT / "kev" / "kev-subset.json", feed)
    print(f"EPSS: {len(epss.json()['data'])} of {len(wanted)} scored; KEV subset: {len(keep)}")
    print("in KEV:", sorted(v["cveID"] for v in keep if v["cveID"] in cves))


def _write(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
