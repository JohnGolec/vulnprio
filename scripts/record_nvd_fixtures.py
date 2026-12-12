"""Record real NVD API responses as test fixtures (run by hand).

    python scripts/record_nvd_fixtures.py [CVE-ID ...]

Writes tests/fixtures/nvd/<CVE-ID>.json for each CVE (default: the ones below, which
the OSV fixtures also use). Each record is cut down to the fields vulnprio reads (id,
status, dates and references) to keep the repo small; the response envelope is kept.

Uses NVD_API_KEY from the environment when set. Without it, requests are spaced to stay
under NVD's free limit of 5 requests per 30 seconds.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from pathlib import Path

import httpx

OUT = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "nvd"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_CVES = [
    "CVE-2021-44228",  # Log4Shell: in KEV, references tagged Exploit
    "CVE-2023-32681",  # requests: no known exploitation
    "CVE-2021-23337",  # lodash: command injection
]
KEEP = ("id", "vulnStatus", "published", "lastModified", "references")
CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def main() -> None:
    cves = sys.argv[1:] or DEFAULT_CVES
    bad = [c for c in cves if not CVE.match(c)]
    if bad:
        sys.exit(f"not CVE ids: {', '.join(bad)}")
    key = os.environ.get("NVD_API_KEY", "").strip()
    headers = {"User-Agent": "vulnprio-fixture-recorder"}
    if key:
        headers["apiKey"] = key
    delay = 0.7 if key else 6.5

    with httpx.Client(timeout=60, headers=headers) as client:
        for i, cve in enumerate(cves):
            if i:
                time.sleep(delay)
            response = client.get(NVD, params={"cveId": cve})
            response.raise_for_status()
            data = response.json()
            for item in data.get("vulnerabilities", []):
                item["cve"] = {k: item["cve"][k] for k in KEEP if k in item["cve"]}
            _write(OUT / f"{cve}.json", data)
            refs = [r for v in data.get("vulnerabilities", []) for r in v["cve"]["references"]]
            exploit = sum(1 for r in refs if "Exploit" in r.get("tags", []))
            print(f"{cve}: {len(refs)} references, {exploit} tagged Exploit")


def _write(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
