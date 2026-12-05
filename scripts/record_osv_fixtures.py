"""Record real OSV.dev responses as test fixtures (run by hand; tests never touch the network).

    python scripts/record_osv_fixtures.py

Writes tests/fixtures/osv/querybatch.json (the request and the response) and one file
per advisory in tests/fixtures/osv/vulns/.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import httpx

OSV = "https://api.osv.dev/v1"
OUT = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "osv"
QUERIES = [
    {"package": {"name": "requests", "ecosystem": "PyPI"}, "version": "2.25.0"},
    {"package": {"name": "lodash", "ecosystem": "npm"}, "version": "4.17.20"},
    {
        "package": {"name": "org.apache.logging.log4j:log4j-core", "ecosystem": "Maven"},
        "version": "2.14.1",
    },
    {"package": {"name": "golang.org/x/text", "ecosystem": "Go"}, "version": "v0.3.6"},
]
SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$")


def main() -> None:
    (OUT / "vulns").mkdir(parents=True, exist_ok=True)
    with httpx.Client(timeout=30, headers={"User-Agent": "vulnprio-fixture-recorder"}) as client:
        request = {"queries": QUERIES}
        response = client.post(f"{OSV}/querybatch", json=request)
        response.raise_for_status()
        batch = response.json()
        _write(OUT / "querybatch.json", {"request": request, "response": batch})

        ids = sorted({v["id"] for r in batch["results"] for v in r.get("vulns", [])})
        for vuln_id in ids:
            if not SAFE_ID.match(vuln_id):
                raise SystemExit(f"unexpected id: {vuln_id!r}")
            detail = client.get(f"{OSV}/vulns/{vuln_id}")
            detail.raise_for_status()
            _write(OUT / "vulns" / f"{vuln_id}.json", detail.json())
    print(f"recorded {len(ids)} advisories into {OUT}")


def _write(path: Path, data: object) -> None:
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
