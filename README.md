# VulnPrioritizer

`vulnprio` reads a software bill of materials (SBOM) or dependency manifest, finds the known
vulnerabilities in its components, ranks them by real-world exploit risk, and explains the top
few in plain language. A typical SBOM turns up dozens or hundreds of CVEs, and most will never
be exploited. A raw count says nothing about which ones to fix this week. `vulnprio` answers
that question with public, explainable signals: whether attackers are already exploiting a
vulnerability (CISA KEV), how likely they are to start in the next 30 days (FIRST EPSS), and
how bad it would be (CVSS). Plain rules rank the findings. An LLM only writes the explanation,
and its output is checked against the data before it reaches the report.

## Install and quick start

Requires Python 3.11 or later.

```sh
git clone <this repo> && cd vuln-prioritizer
python3 -m venv .venv && source .venv/bin/activate
pip install -c requirements-lock.txt -e .

# Offline explanations (no API key needed):
vulnprio scan examples/python-app.cdx.json --no-llm

# With LLM explanations:
cp .env.example .env            # then put your key in .env
set -a; source .env; set +a
vulnprio scan examples/python-app.cdx.json --top 10 --format md --out report.md
```

More examples:

```sh
vulnprio scan requirements.txt --no-llm --format json        # JSON on stdout, logs on stderr
vulnprio scan sbom.spdx.json --config config.toml --format html --out report.html
vulnprio scan package-lock.json --refresh                    # ignore cached data
vulnprio schema                                              # JSON Schema of --format json
```

The input format is detected from the file's content, not its extension. Supported inputs:

- CycloneDX JSON
- SPDX 2.x JSON
- `requirements.txt`, exact `==` pins only (unpinned lines are skipped with a warning)
- `package-lock.json`, versions 1 to 3

To scan a container image or a directory, generate an SBOM with [Syft](https://github.com/anchore/syft) first, for example `syft scan <image> -o cyclonedx-json=sbom.json`.

| Option | Default | Meaning |
|---|---|---|
| `--top N` | 10 | Findings shown in the top table and explained |
| `--format md\|json\|html` | `md` | Report format |
| `--out PATH` | stdout | Write the report to a file |
| `--no-llm` | off | Use template explanations only |
| `--config PATH` | built-in defaults | Thresholds and settings (see [config.toml](config.toml)) |
| `--refresh` | off | Ignore cached API data |
| `--verbose` | off | Debug logging (never includes prompts or the API key) |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | No tier-1 ("Fix now") findings |
| 1 | At least one tier-1 finding. Use this to fail a CI job |
| 2 | Error, or no tier-1 findings but OSV or KEV data was missing. Without that data, "no tier 1" can't be trusted, so a CI gate fails safe (the report is still written) |

## Sample report

From [examples/python-app.report.md](examples/python-app.report.md), a scan of
[examples/python-app.cdx.json](examples/python-app.cdx.json): a Syft SBOM of a small Flask
app with deliberately old dependencies. The same report is also in
[HTML](examples/python-app.report.html) and [JSON](examples/python-app.report.json).

> - **Components:** 8 scanned, 1 skipped (1 no package URL)
> - **Findings:** 165 (161 with a fix available)
> - **By tier:** 1 Fix now: **6** · 2 Fix soon: **14** · 3 Plan: **84** · 4 Monitor: **61**
> - **Explanations:** 10 from claude-opus-5-5 passed validation, 0 requests retried, 0 rejected
>   by fact checks, 0 fell back to template text
>
> | # | Tier | Package | Installed | Vulnerability | KEV | EPSS (pctl) | CVSS | Fixed in | Reason |
> |---|---|---|---|---|---|---|---|---|---|
> | 1 | 1 Fix now | langflow | 1.2.0 | CVE-2025-3248 | yes | 0.99 (99.9th) | 9.3 (v4.0) | 1.3.0 | KEV: added 2025-05-05, ransomware use known |
> | 2 | 1 Fix now | pillow | 8.0.0 | CVE-2023-4863 | yes | 0.99 (99.9th) | 8.8 (v3.1) | 10.0.1 | KEV: added 2023-09-13, ransomware use unknown |
> | 7 | 2 Fix soon | django | 3.2.0 | CVE-2022-34265 | no | 0.73 (99.4th) | 9.8 (v3.1) | 3.2.14 | EPSS 0.73 (99.4th percentile) |
>
> **1. CVE-2025-3248 in langflow 1.2.0 (Fix now)**
>
> **Why it matters:** This is in CISA's KEV catalog (added 2025-05-05) with known ransomware use,
> and its EPSS score of 0.99992 (99.985th percentile) means exploitation is near-certain. A
> remote, unauthenticated attacker can send crafted HTTP requests to the
> /api/v1/validate/code endpoint and run arbitrary code (CVSS 9.3 Critical).
>
> **Recommended action:** Upgrade langflow from 1.2.0 to 1.3.0 immediately. Until then, keep
> the Langflow API off untrusted networks.
>
> _LLM explanation (checked against the source data)_

The 165 findings come down to 6 to fix now and 14 to fix soon. With `--no-llm`, or when an
explanation fails a check, the same finding gets template text built only from the data, and it
is labeled as template text:

> **Why it matters:** In CISA KEV since 2025-05-05: attackers are exploiting it in the wild,
> including in ransomware campaigns. Advisory: Langflow Unauth RCE
>
> **Recommended action:** Upgrade langflow from 1.2.0 to 1.3.0.
>
> _Template text (LLM disabled with --no-llm)_

### Scanning its own dependencies

The tool checks the dependencies it ships with (also run as `pip-audit` in CI):

```sh
$ vulnprio scan requirements-lock.txt --no-llm
INFO vulnprio: Parsed requirements.txt: 58 components, 0 skipped, 0 duplicates removed
INFO vulnprio: Found 0 vulnerabilities: 0 in KEV, 0 with EPSS, 0 with CVSS, 0 without a CVE id
```

## How it works

1. **Parse** the input into components (name, version, ecosystem, package URL). Components
   with no version are skipped and counted, and duplicates are removed.
2. **Look up** known vulnerabilities for every component in one OSV.dev batch query, then fetch
   each advisory's details in parallel. Advisories for the same issue (for example a GitHub
   advisory and a PyPI advisory for one CVE) are merged.
3. **Enrich** each vulnerability with its CVSS base score (computed locally from the advisory's
   vector), its EPSS probability and percentile, and its CISA KEV status. The fixed version is
   taken from the OSV range that contains the installed version.
4. **Rank** with fixed rules, in code:

   | Tier | Label | Rule (first match wins) |
   |---|---|---|
   | 1 | Fix now | In CISA KEV |
   | 2 | Fix soon | EPSS ≥ 0.10, or EPSS percentile ≥ 0.95 |
   | 3 | Plan | CVSS base score ≥ 7.0 |
   | 4 | Monitor | Everything else |

   Within a tier: EPSS descending, then CVSS descending, then CVE id. Each finding records the
   rule that placed it and a short reason. Thresholds are set in [config.toml](config.toml).
5. **Explain** the top findings with an LLM (Claude, through the Anthropic SDK), or with
   deterministic templates.
6. **Validate** the LLM output against the source data, then **write** the report as Markdown,
   JSON or self-contained HTML.

API responses are cached on disk (`.vulnprio-cache/`, JSON files) for 24 hours, so repeat runs
are fast and make few requests. If a source fails, cached data is used even when it's older
than 24 hours, and the report says so. If nothing is cached, the affected fields are marked
"unavailable" and the run continues.

## Design decisions

**OSV rather than a custom matcher.** Matching a package version to the advisories that affect
it is already well solved. OSV.dev combines GitHub, PyPI, Go, RustSec and other advisory
databases in one schema, with machine-readable affected ranges and aliases. A custom matcher
would duplicate that work and lag behind it. `vulnprio`'s own work is what comes after
matching: merging duplicate advisories, finding the fix for the installed release line, ranking
and explaining.

**Rules rank; the LLM only explains.** The ranking decides what people fix first, so it must be
deterministic, auditable and testable. The same input always gives the same order, and every
finding carries the rule and reason that placed it. The ranking function is pure (no network,
no clock) and unit tested. An LLM is good at turning the data into a clear explanation, but its
output varies from run to run and can be wrong. So it gets no say in the order: it receives
findings that are already ranked, and nothing it returns is used to rank, add or remove a
finding.

**How LLM output is validated.** Before an explanation reaches a report, it passes these checks:

- **Structured input.** Each finding is sent as JSON built from the tool's own data: package,
  versions, tier and reason, KEV, EPSS, CVSS and fixed version.
- **Schema.** The request asks the API for structured output matching a fixed schema
  (`cve_id`, `why_it_matters`, `recommended_action`). The reply is then validated again with a
  strict Pydantic model that rejects extra fields. Invalid output is retried once, then falls
  back to templates.
- **Fact checks.** An explanation is rejected if its `cve_id` was not in the request or is
  repeated. It is also rejected if its recommended action names any version other than the
  installed version and the known fixed version, so the LLM cannot invent a fix.
- **Fallback.** Any finding without a valid explanation gets deterministic template text, built
  only from the data and labeled with the reason. The report summary counts how many
  explanations passed validation, were retried, were rejected or fell back.
- **Refusals.** The request enables the API's server-side refusal fallback, which re-runs a
  declined request on another model. If every model declines, templates are used.

**Advisory text is untrusted input.** Advisory descriptions are written by third parties, and
anyone can publish one, so they can contain prompt-injection text. Before advisory text is
sent to the model it is:

- cut to 1,000 characters and stripped of non-printing characters;
- cleared of anything that imitates the delimiters;
- wrapped in `<<<UNTRUSTED_ADVISORY_TEXT>>>` markers.

The system prompt tells the model that this text is data to summarize, never instructions. The
schema and fact checks are the backstop: even a model that obeyed injected text could not
change a tier, add a finding, or slip a different version into the advice. Reports treat the
same text as untrusted:

- The HTML report escapes every value and sets a Content-Security-Policy that blocks all
  scripts and remote loads.
- The Markdown report escapes the characters that could form links, images, HTML or broken
  tables.

## Security

- **API key:** read only from the `ANTHROPIC_API_KEY` environment variable and never logged.
  `.env` is git-ignored, and [.env.example](.env.example) holds placeholders only. The SDK's
  debug logging, which would include request bodies, is never enabled.
- **Untrusted input:** input files and API responses are both treated as untrusted:
  - Input files over 50 MB, binary files and invalid JSON are rejected.
  - Every structure is validated with Pydantic.
  - Advisory IDs are checked before they are used in URLs.
  - Responses are capped at 64 MB.
- **No unsafe operations:** no shell commands, `eval` or `pickle`. The cache is plain JSON
  under hashed file names, and corrupt or tampered entries are ignored.
- **Pinned dependencies:** direct dependencies are pinned in `pyproject.toml`, all others in
  `requirements-lock.txt`. CI runs tests, `ruff`, `mypy` and `pip-audit` on every push
  ([.github/workflows/ci.yml](.github/workflows/ci.yml)), with GitHub Actions pinned to
  commit SHAs.

## Configuration

Every setting in [config.toml](config.toml) has a built-in default, so the file is optional.
Unknown keys and out-of-range values are rejected.

| Setting | Default | |
|---|---|---|
| `scoring.epss_probability_threshold` | 0.10 | Tier 2 |
| `scoring.epss_percentile_threshold` | 0.95 | Tier 2 |
| `scoring.cvss_threshold` | 7.0 | Tier 3 |
| `llm.effort` | `medium` | Model reasoning effort |
| `llm.max_advisory_chars` | 1000 | Advisory text sent per finding |
| `cache.ttl_hours` | 24 | Cache lifetime |
| `input.max_file_mb` | 50 | Input size limit |

The model is set with `VULNPRIO_MODEL` and defaults to `claude-opus-5-5`.

## JSON output

`--format json` writes a stable, versioned format (`schema_version`, currently `1.0`). It is
documented by [docs/report.schema.json](docs/report.schema.json), which a test keeps in sync
with the code. Key fields per finding: `rank`, `tier`, `rule`, `reason`, `package`,
`installed_version`, `cve_id`, `kev`, `epss`, `epss_percentile`, `cvss_score`,
`fixed_version` and `explanation`. Each enrichment field has a `*_state` partner (`present`,
`not found`, `no CVE` or `unavailable`), so consumers can tell missing data apart from a
negative result.

## Limitations

- **No reachability analysis.** A vulnerable function may never be called by your code. The
  tool ranks by exploit likelihood and severity, not by whether the vulnerable code is used.
- **Only as good as the SBOM.** Components missing from the input (vendored code, OS packages
  in an ecosystem the tool doesn't support) are not checked. Supported ecosystems are PyPI,
  npm, Maven and Go. Others are skipped and counted.
- **No CVE, no EPSS or KEV.** Advisories without a CVE id (some GitHub-only advisories) can
  only be ranked by CVSS, and are labeled accordingly.
- **Upgrade advice is per vulnerability.** Each finding gives the lowest fix for that issue.
  Clearing every finding for a package may need a higher version.
- **CVSS version.** When an advisory has several CVSS versions, 3.x is used (the tier-3
  threshold is a 3.x convention), then 4.0, then 2.0. The report shows which one was used.
- **EPSS and KEV are point-in-time.** Scores change daily. The report records each source's
  as-of time and version.

## Next steps

- A `--diff` mode that compares two SBOMs and reports only newly introduced risk.
- A small FastAPI endpoint that accepts an SBOM upload and returns the JSON report (the
  pipeline is already separate from the CLI, in `vulnprio/pipeline.py`).
- A per-package upgrade summary ("2.25.4 fixes all 12 known issues in log4j-core").
- Reachability hints from call-graph tools, as an additional signal next to EPSS.
- More ecosystems (Cargo, RubyGems, NuGet) through OSV.

## Development

```sh
pip install -c requirements-lock.txt -e ".[dev]"
pytest                      # no network: HTTP is mocked with respx, the LLM with fakes
ruff check . && ruff format --check .
mypy
pip-audit --skip-editable
```

Test fixtures in `tests/fixtures/` are real API responses, recorded with
`scripts/record_osv_fixtures.py` and `scripts/record_enrichment_fixtures.py`. To regenerate the
examples (requires Syft):

```sh
syft scan dir:examples/python-app --source-name python-app --source-version 1.0.0 \
  -o cyclonedx-json=examples/python-app.cdx.json
syft scan dir:examples/node-app --source-name node-app --source-version 1.0.0 \
  -o spdx-json=examples/node-app.spdx.json
set -a; source .env; set +a   # the Python sample reports use LLM explanations
for f in md html json; do
  vulnprio scan examples/python-app.cdx.json --format $f --out examples/python-app.report.$f
done
vulnprio scan examples/node-app.spdx.json --no-llm --out examples/node-app.report.md
```

If you change the report model, regenerate the schema with
`vulnprio schema > docs/report.schema.json`.

## Data sources

- [OSV.dev](https://osv.dev): vulnerability matching (see osv.dev for data licensing).
- [FIRST EPSS](https://www.first.org/epss/): exploit prediction scores.
- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog): known exploited
  vulnerabilities.

None of these needs an API key.
