# Vulnerability report: python-app.cdx.json

Generated 2026-12-09 18:13 UTC by vulnprio 0.1.0 from CycloneDX JSON input.

## Summary

- **Components:** 8 scanned, 1 skipped (1 no package URL)
- **Findings:** 165 (161 with a fix available)
- **By tier:** 1 Fix now: **6** · 2 Fix soon: **14** · 3 Plan: **84** · 4 Monitor: **61**
- **Explanations:** 10 from claude-opus-5-5 passed validation, 0 requests retried, 0 rejected by fact checks, 0 fell back to template text
- **Thresholds:** EPSS ≥ 0.1 or percentile ≥ 0.95 (tier 2); CVSS ≥ 7.0 (tier 3)

| Source | Status | As of | Version | Notes |
|---|---|---|---|---|
| OSV.dev | ok | 2026-12-04 20:42 UTC |  |  |
| FIRST EPSS | ok | 2026-12-09 17:04 UTC | scores dated 2026-12-09 |  |
| CISA KEV | ok | 2026-12-09 17:04 UTC | catalog 2026.12.08 |  |

## Top findings

| # | Tier | Package | Installed | Vulnerability | KEV | EPSS (pctl) | CVSS | Fixed in | Reason |
|---|---|---|---|---|---|---|---|---|---|
| 1 | 1 Fix now | langflow | 1.2.0 | CVE-2025-3248 | yes | 0.99 (99.9th) | 9.3 (v4.0) | 1.3.0 | KEV: added 2025-05-05, ransomware use known |
| 2 | 1 Fix now | pillow | 8.0.0 | CVE-2023-4863 | yes | 0.99 (99.9th) | 8.8 (v3.1) | 10.0.1 | KEV: added 2023-09-13, ransomware use unknown |
| 3 | 1 Fix now | langflow | 1.2.0 | CVE-2026-33017 | yes | 0.96 (99.8th) | 9.8 (v3.1) | 1.9.0 | KEV: added 2026-03-25, ransomware use unknown |
| 4 | 1 Fix now | langflow | 1.2.0 | CVE-2025-34291 | yes | 0.93 (99.8th) | 8.8 (v3.1) | 1.7.0 | KEV: added 2026-05-21, ransomware use unknown |
| 5 | 1 Fix now | langflow | 1.2.0 | CVE-2026-55255 | yes | 0.69 (99.3rd) | 8.4 (v3.1) | 1.9.1 | KEV: added 2026-07-07, ransomware use unknown |
| 6 | 1 Fix now | langflow | 1.2.0 | CVE-2026-0770 | yes | 0.62 (99.2nd) | 8.9 (v4.0) | no fix available | KEV: added 2026-07-21, ransomware use unknown |
| 7 | 2 Fix soon | django | 3.2.0 | CVE-2022-34265 | no | 0.73 (99.4th) | 9.8 (v3.1) | 3.2.14 | EPSS 0.73 (99.4th percentile) |
| 8 | 2 Fix soon | django | 3.2.0 | CVE-2023-24580 | no | 0.62 (99.2nd) | 7.5 (v3.1) | 3.2.18 | EPSS 0.62 (99.2nd percentile) |
| 9 | 2 Fix soon | django | 3.2.0 | CVE-2022-23833 | no | 0.53 (99th) | 7.5 (v3.1) | 3.2.12 | EPSS 0.53 (99th percentile) |
| 10 | 2 Fix soon | django | 3.2.0 | CVE-2023-46695 | no | 0.53 (99th) | 7.5 (v3.1) | 3.2.23 | EPSS 0.53 (99th percentile) |

## Explanations

### 1. CVE-2025-3248 in langflow 1.2.0 (Fix now)

**Why it matters:** This is listed in CISA's KEV catalog (added 2025-05-05) with known ransomware use, and its EPSS score is 0.99 (99.9th percentile), so it is being actively exploited. It is a Critical code injection flaw (CVSS 9.3, v4.0) in the /api/v1/validate/code endpoint. A remote, unauthenticated attacker can send crafted HTTP requests to run arbitrary code on the Langflow server.

**Recommended action:** Upgrade langflow from 1.2.0 to 1.3.0.

_LLM explanation (checked against the source data)_ · Advisory: GHSA-rvqx-wpfh-mfx7 <https://osv.dev/vulnerability/GHSA-rvqx-wpfh-mfx7>

### 2. CVE-2023-4863 in pillow 8.0.0 (Fix now)

**Why it matters:** This is in the KEV catalog (added 2023-09-13) and has an EPSS score of 0.99 (99.9th percentile), so it is being actively exploited. It is a High-severity (CVSS 8.8, v3.1) heap buffer overflow in the bundled libwebp's BuildHuffmanTable. A remote attacker can use crafted WebP content to perform an out-of-bounds memory write, which can lead to code execution.

**Recommended action:** Upgrade pillow from 8.0.0 to 10.0.1.

_LLM explanation (checked against the source data)_ · Advisory: GHSA-j7hp-h8jx-5ppr <https://osv.dev/vulnerability/GHSA-j7hp-h8jx-5ppr>

### 3. CVE-2026-33017 in langflow 1.2.0 (Fix now)

**Why it matters:** This is in the KEV catalog (added 2026-03-25) with an EPSS score of 0.96 (99.8th percentile) and a Critical CVSS score of 9.8 (v3.1). The public flow build endpoint needs no authentication, yet it accepts attacker-supplied flow data and passes the embedded Python code to exec() without sandboxing. Any remote attacker can run arbitrary code on the server. This is a separate issue from the CVE-2025-3248 fix.

**Recommended action:** Upgrade langflow from 1.2.0 to 1.9.0.

_LLM explanation (checked against the source data)_ · Advisory: GHSA-vwmf-pq79-vjvx <https://osv.dev/vulnerability/GHSA-vwmf-pq79-vjvx>

### 4. CVE-2025-34291 in langflow 1.2.0 (Fix now)

**Why it matters:** This is in the KEV catalog (added 2026-05-21) with an EPSS score of 0.93 (99.8th percentile) and a High CVSS score of 8.8 (v3.1). An overly permissive CORS policy combined with a SameSite=None refresh-token cookie lets a malicious webpage obtain fresh tokens for a victim's session. The attacker can then take over the account and use Langflow's built-in code execution to fully compromise the system.

**Recommended action:** Upgrade langflow from 1.2.0 to 1.7.0.

_LLM explanation (checked against the source data)_ · Advisory: GHSA-577h-p2hh-v4mv <https://osv.dev/vulnerability/GHSA-577h-p2hh-v4mv>

### 5. CVE-2026-55255 in langflow 1.2.0 (Fix now)

**Why it matters:** This is in the KEV catalog (added 2026-07-07) with an EPSS score of 0.69 (99.3rd percentile) and a High CVSS score of 8.4 (v3.1). An IDOR flaw in the /api/v1/responses endpoint does not check flow ownership. Any authenticated user can execute another user's flow just by supplying its flow ID.

**Recommended action:** Upgrade langflow from 1.2.0 to 1.9.1.

_LLM explanation (checked against the source data)_ · Advisory: GHSA-qrpv-q767-xqq2 <https://osv.dev/vulnerability/GHSA-qrpv-q767-xqq2>

### 6. CVE-2026-0770 in langflow 1.2.0 (Fix now)

**Why it matters:** This is in the KEV catalog (added 2026-07-21) with an EPSS score of 0.62 (99.2nd percentile) and a High CVSS score of 8.9 (v4.0). Flawed handling of the exec\_globals parameter on the validate endpoint lets remote attackers execute arbitrary code without authentication. According to the advisory, that code can run in the context of root.

**Recommended action:** No fixed version is available yet. Block or restrict network access to the Langflow validate endpoint, avoid exposing Langflow to untrusted networks, and monitor for a patched release and for signs of exploitation.

_LLM explanation (checked against the source data)_ · Advisory: GHSA-g22f-v6f7-2hrh <https://osv.dev/vulnerability/GHSA-g22f-v6f7-2hrh>

### 7. CVE-2022-34265 in django 3.2.0 (Fix soon)

**Why it matters:** This is not in KEV, but it is ranked Fix soon because of its EPSS score of 0.73 (99.4th percentile), and it carries a Critical CVSS score of 9.8 (v3.1). Django's Trunc() and Extract() functions are open to SQL injection when untrusted data is used as the kind or lookup\_name value. Applications that limit these values to a known safe list are not affected.

**Recommended action:** Upgrade django from 3.2.0 to 3.2.14.

_LLM explanation (checked against the source data)_ · Advisory: GHSA-p64x-8rxx-wf6q <https://osv.dev/vulnerability/GHSA-p64x-8rxx-wf6q>

### 8. CVE-2023-24580 in django 3.2.0 (Fix soon)

**Why it matters:** This is not in KEV, but it is ranked Fix soon because of its EPSS score of 0.62 (99.2nd percentile), with a High CVSS score of 7.5 (v3.1). Sending multipart form requests with an excessive number of parts can exhaust open files or memory. Attackers can use this to cause a denial of service.

**Recommended action:** Upgrade django from 3.2.0 to 3.2.18.

_LLM explanation (checked against the source data)_ · Advisory: GHSA-2hrw-hx67-34x6 <https://osv.dev/vulnerability/GHSA-2hrw-hx67-34x6>

### 9. CVE-2022-23833 in django 3.2.0 (Fix soon)

**Why it matters:** This is not in KEV, but it is ranked Fix soon because of its EPSS score of 0.53 (99th percentile), with a High CVSS score of 7.5 (v3.1). Certain inputs to multipart forms can send Django's MultiPartParser into an infinite loop while parsing files. Attackers can use this to tie up the server and cause a denial of service.

**Recommended action:** Upgrade django from 3.2.0 to 3.2.12.

_LLM explanation (checked against the source data)_ · Advisory: GHSA-6cw3-g6wv-c2xv <https://osv.dev/vulnerability/GHSA-6cw3-g6wv-c2xv>

### 10. CVE-2023-46695 in django 3.2.0 (Fix soon)

**Why it matters:** This is not in KEV, but it is ranked Fix soon because of its EPSS score of 0.53 (99th percentile), with a High CVSS score of 7.5 (v3.1). On Windows, NFKC Unicode normalization is slow, so sending very large Unicode input to UsernameField can cause a denial of service.

**Recommended action:** Upgrade django from 3.2.0 to 3.2.23.

_LLM explanation (checked against the source data)_ · Advisory: GHSA-qmf9-6jqf-j8fq <https://osv.dev/vulnerability/GHSA-qmf9-6jqf-j8fq>

## All other findings

| # | Tier | Package | Installed | Vulnerability | KEV | EPSS (pctl) | CVSS | Fixed in |
|---|---|---|---|---|---|---|---|---|
| 11 | 2 Fix soon | django | 3.2.0 | CVE-2023-23969 | no | 0.47 (98th) | 7.5 (v3.1) | 3.2.17 |
| 12 | 2 Fix soon | django | 3.2.0 | CVE-2021-35042 | no | 0.44 (98th) | 9.8 (v3.1) | 3.2.5 |
| 13 | 2 Fix soon | langflow | 1.2.0 | CVE-2026-27966 | no | 0.35 (98th) | 9.8 (v3.1) | no fix available |
| 14 | 2 Fix soon | langflow | 1.2.0 | CVE-2026-21445 | no | 0.35 (98th) | 8.8 (v4.0) | 1.7.1 |
| 15 | 2 Fix soon | langflow | 1.2.0 | CVE-2026-33309 | no | 0.31 (98th) | 9.9 (v3.1) | 1.9.0 |
| 16 | 2 Fix soon | django | 3.2.0 | CVE-2025-57833 | no | 0.23 (97th) | 7.1 (v3.1) | 4.2.24 |
| 17 | 2 Fix soon | langflow | 1.2.0 | CVE-2026-33497 | no | 0.21 (97th) | 8.7 (v4.0) | 1.7.1 |
| 18 | 2 Fix soon | django | 3.2.0 | CVE-2025-64459 | no | 0.19 (97th) | 9.1 (v3.1) | 4.2.26 |
| 19 | 2 Fix soon | django | 3.2.0 | CVE-2022-28346 | no | 0.18 (97th) | 9.8 (v3.1) | 3.2.13 |
| 20 | 2 Fix soon | langflow | 1.2.0 | CVE-2026-55450 | no | 0.16 (97th) | 9.3 (v3.1) | 1.9.1 |
| 21 | 3 Plan | langflow | 1.2.0 | CVE-2026-7873 | no | 0.06 (94th) | 9.9 (v3.1) | 1.10.1.rc0 (pre-release) |
| 22 | 3 Plan | langflow | 1.2.0 | CVE-2025-68477 | no | 0.06 (94th) | 7.7 (v3.1) | 1.7.1 |
| 23 | 3 Plan | langflow | 1.2.0 | CVE-2026-33484 | no | 0.06 (93rd) | 7.5 (v3.1) | 1.9.0 |
| 24 | 3 Plan | pyyaml | 5.3.1 | CVE-2020-14343 | no | 0.06 (93rd) | 9.8 (v3.1) | 5.4 |
| 25 | 3 Plan | langflow | 1.2.0 | CVE-2025-68478 | no | 0.06 (93rd) | 7.1 (v3.1) | 1.7.1 |
| 26 | 3 Plan | django | 3.2.0 | CVE-2021-33571 | no | 0.05 (92nd) | 7.5 (v3.1) | 3.2.4 |
| 27 | 3 Plan | pillow | 8.0.0 | CVE-2021-27922 | no | 0.04 (92nd) | 7.5 (v3.1) | 8.1.2 |
| 28 | 3 Plan | django | 3.2.0 | CVE-2021-31542 | no | 0.04 (92nd) | 7.5 (v3.1) | 3.2.1 |
| 29 | 3 Plan | langflow | 1.2.0 | CVE-2026-42048 | no | 0.04 (91st) | 9.6 (v3.1) | 1.9.0 |
| 30 | 3 Plan | django | 3.2.0 | CVE-2022-41323 | no | 0.03 (90th) | 7.5 (v3.1) | 3.2.16 |
| 31 | 3 Plan | pillow | 8.0.0 | CVE-2022-22817 | no | 0.03 (90th) | 9.8 (v3.1) | 9.0.1 |
| 32 | 3 Plan | pillow | 8.0.0 | CVE-2021-23437 | no | 0.03 (88th) | 7.5 (v3.1) | 8.3.2 |
| 33 | 3 Plan | pillow | 8.0.0 | CVE-2021-27921 | no | 0.03 (88th) | 7.5 (v3.1) | 8.1.2 |
| 34 | 3 Plan | urllib3 | 1.26.5 | CVE-2026-21441 | no | 0.03 (88th) | 7.5 (v3.1) | 2.6.3 |
| 35 | 3 Plan | pillow | 8.0.0 | CVE-2021-27923 | no | 0.03 (88th) | 7.5 (v3.1) | 8.1.2 |
| 36 | 3 Plan | django | 3.2.0 | CVE-2023-36053 | no | 0.02 (87th) | 7.5 (v3.1) | 3.2.20 |
| 37 | 3 Plan | django | 3.2.0 | CVE-2022-28347 | no | 0.02 (87th) | 9.8 (v3.1) | 3.2.13 |
| 38 | 3 Plan | pillow | 8.0.0 | CVE-2022-24303 | no | 0.02 (86th) | 9.1 (v3.1) | 9.0.1 |
| 39 | 3 Plan | pillow | 8.0.0 | CVE-2021-34552 | no | 0.02 (86th) | 9.8 (v3.1) | 8.3.0 |
| 40 | 3 Plan | pillow | 8.0.0 | CVE-2021-28676 | no | 0.02 (85th) | 7.5 (v3.1) | 8.2.0 |
| 41 | 3 Plan | pillow | 8.0.0 | CVE-2021-28677 | no | 0.02 (85th) | 7.5 (v3.1) | 8.2.0 |
| 42 | 3 Plan | pillow | 8.0.0 | CVE-2021-25287 | no | 0.02 (84th) | 9.1 (v3.1) | 8.2.0 |
| 43 | 3 Plan | pillow | 8.0.0 | CVE-2021-25288 | no | 0.02 (84th) | 9.1 (v3.1) | 8.2.0 |
| 44 | 3 Plan | pillow | 8.0.0 | CVE-2021-25290 | no | 0.02 (84th) | 7.5 (v3.1) | 8.1.1 |
| 45 | 3 Plan | django | 3.2.0 | CVE-2021-45115 | no | 0.02 (83rd) | 7.5 (v3.1) | 3.2.11 |
| 46 | 3 Plan | django | 3.2.0 | CVE-2021-44420 | no | 0.02 (82nd) | 7.3 (v3.1) | 3.2.10 |
| 47 | 3 Plan | pillow | 8.0.0 | CVE-2021-25289 | no | 0.02 (81st) | 9.8 (v3.1) | 8.1.1 |
| 48 | 3 Plan | django | 3.2.0 | CVE-2021-45116 | no | 0.01 (81st) | 7.5 (v3.1) | 3.2.11 |
| 49 | 3 Plan | django | 3.2.0 | CVE-2025-64458 | no | 0.01 (80th) | 7.5 (v3.1) | 4.2.26 |
| 50 | 3 Plan | pillow | 8.0.0 | CVE-2020-35654 | no | 0.01 (80th) | 8.8 (v3.1) | 8.1.0 |
| 51 | 3 Plan | pillow | 8.0.0 | CVE-2026-112403 | no | 0.01 (78th) | 9.2 (v4.0) | 13.0.0 |
| 52 | 3 Plan | pillow | 8.0.0 | CVE-2023-50447 | no | 0.01 (78th) | 8.1 (v3.1) | 10.2.0 |
| 53 | 3 Plan | pillow | 8.0.0 | CVE-2020-35653 | no | 0.01 (77th) | 7.1 (v3.1) | 8.1.0 |
| 54 | 3 Plan | pillow | 8.0.0 | CVE-2022-45198 | no | 0.01 (77th) | 7.5 (v3.1) | 9.2.0 |
| 55 | 3 Plan | pillow | 8.0.0 | CVE-2021-25293 | no | 0.01 (76th) | 7.5 (v3.1) | 8.1.1 |
| 56 | 3 Plan | langflow | 1.2.0 | CVE-2026-33873 | no | 0.01 (76th) | 9.3 (v4.0) | 1.9.0 |
| 57 | 3 Plan | langflow | 1.2.0 | CVE-2026-105697 | no | 0.01 (75th) | 9.9 (v3.1) | 1.10.3 |
| 58 | 3 Plan | pillow | 8.0.0 | CVE-2021-25291 | no | 0.01 (73rd) | 7.5 (v3.1) | 8.2.0 |
| 59 | 3 Plan | django | 3.2.0 | CVE-2023-31047 | no | 0.01 (73rd) | 9.8 (v3.1) | 3.2.19 |
| 60 | 3 Plan | pillow | 8.0.0 | CVE-2023-44271 | no | 0.01 (72nd) | 7.5 (v3.1) | 10.0.0 |
| 61 | 3 Plan | pillow | 8.0.0 | CVE-2026-112900 | no | 0.01 (71st) | 9.2 (v4.0) | 13.0.0 |
| 62 | 3 Plan | flask | 2.0.0 | CVE-2023-30861 | no | 0.01 (70th) | 7.5 (v3.1) | 2.2.5 |
| 63 | 3 Plan | django | 3.2.0 | CVE-2026-15307 | no | 0.01 (67th) | 8.8 (v3.1) | 5.2.17 |
| 64 | 3 Plan | pillow | 8.0.0 | CVE-2026-112393 | no | 0.01 (64th) | 9.2 (v4.0) | 13.0.0 |
| 65 | 3 Plan | django | 3.2.0 | CVE-2022-36359 | no | 0.0093 (62nd) | 8.8 (v3.1) | 3.2.15 |
| 66 | 3 Plan | langflow | 1.2.0 | CVE-2026-48519 | no | 0.0092 (61st) | 9.6 (v3.1) | 1.9.2 |
| 67 | 3 Plan | langflow | 1.2.0 | CVE-2026-10561 | no | 0.0082 (58th) | 9.9 (v3.1) | 1.10.1 |
| 68 | 3 Plan | urllib3 | 1.26.5 | CVE-2025-66418 | no | 0.0073 (55th) | 8.9 (v4.0) | 2.6.0 |
| 69 | 3 Plan | urllib3 | 1.26.5 | CVE-2025-66471 | no | 0.0073 (55th) | 8.9 (v4.0) | 2.6.0 |
| 70 | 3 Plan | pillow | 8.0.0 | CVE-2026-112398 | no | 0.0069 (54th) | 9.2 (v4.0) | 13.0.0 |
| 71 | 3 Plan | pillow | 8.0.0 | CVE-2026-112902 | no | 0.0063 (52nd) | 8.8 (v4.0) | 13.0.0 |
| 72 | 3 Plan | pillow | 8.0.0 | CVE-2026-96640 | no | 0.0060 (50th) | 8.2 (v4.0) | 13.0.0 |
| 73 | 3 Plan | langflow | 1.2.0 | CVE-2025-57760 | no | 0.0059 (50th) | 8.8 (v3.1) | 1.5.1 |
| 74 | 3 Plan | pillow | 8.0.0 | CVE-2026-112402 | no | 0.0059 (50th) | 8.7 (v4.0) | 13.0.0 |
| 75 | 3 Plan | pillow | 8.0.0 | CVE-2026-112894 | no | 0.0059 (50th) | 8.7 (v4.0) | 13.0.0 |
| 76 | 3 Plan | pillow | 8.0.0 | CVE-2026-112895 | no | 0.0059 (50th) | 8.7 (v4.0) | 13.0.0 |
| 77 | 3 Plan | pillow | 8.0.0 | CVE-2026-112390 | no | 0.0059 (49th) | 8.2 (v4.0) | 13.0.0 |
| 78 | 3 Plan | pillow | 8.0.0 | CVE-2026-112406 | no | 0.0057 (48th) | 8.7 (v4.0) | 13.0.0 |
| 79 | 3 Plan | pillow | 8.0.0 | CVE-2026-112397 | no | 0.0053 (46th) | 8.7 (v4.0) | 13.0.0 |
| 80 | 3 Plan | pillow | 8.0.0 | CVE-2026-112392 | no | 0.0053 (46th) | 8.2 (v4.0) | 13.0.0 |
| 81 | 3 Plan | jinja2 | 2.11.2 | CVE-2024-56326 | no | 0.0052 (45th) | 7.8 (v3.1) | 3.1.5 |
| 82 | 3 Plan | pillow | 8.0.0 | CVE-2026-55379 | no | 0.0052 (45th) | 7.5 (v3.1) | 12.3.0 |
| 83 | 3 Plan | langflow | 1.2.0 | CVE-2026-34046 | no | 0.0052 (45th) | 8.7 (v4.0) | 1.5.1 |
| 84 | 3 Plan | pillow | 8.0.0 | CVE-2026-55380 | no | 0.0051 (45th) | 7.5 (v3.1) | 12.3.0 |
| 85 | 3 Plan | pillow | 8.0.0 | CVE-2026-112892 | no | 0.0050 (44th) | 8.7 (v4.0) | 13.0.0 |
| 86 | 3 Plan | pillow | 8.0.0 | CVE-2026-112897 | no | 0.0047 (43rd) | 8.7 (v4.0) | 13.0.0 |
| 87 | 3 Plan | pillow | 8.0.0 | CVE-2026-128067 | no | 0.0047 (42nd) | 8.4 (v4.0) | 13.0.0 |
| 88 | 3 Plan | pillow | 8.0.0 | CVE-2026-54058 | no | 0.0047 (42nd) | 8.3 (v4.0) | 12.3.0 |
| 89 | 3 Plan | pillow | 8.0.0 | CVE-2026-112896 | no | 0.0047 (42nd) | 8.8 (v4.0) | 13.0.0 |
| 90 | 3 Plan | pillow | 8.0.0 | CVE-2026-59197 | no | 0.0044 (40th) | 8.2 (v3.1) | 12.3.0 |
| 91 | 3 Plan | urllib3 | 1.26.5 | CVE-2026-97689 | no | 0.0044 (40th) | 8.9 (v4.0) | 2.8.0 |
| 92 | 3 Plan | langflow | 1.2.0 | CVE-2026-33053 | no | 0.0043 (39th) | 7.1 (v4.0) | 1.9.0 |
| 93 | 3 Plan | pillow | 8.0.0 | CVE-2026-96644 | no | 0.0043 (39th) | 7.1 (v4.0) | 13.0.0 |
| 94 | 3 Plan | langflow | 1.2.0 | CVE-2026-55447 | no | 0.0043 (39th) | 9.6 (v3.1) | 1.9.2 |
| 95 | 3 Plan | pillow | 8.0.0 | CVE-2026-54060 | no | 0.0041 (38th) | 7.5 (v3.1) | 12.3.0 |
| 96 | 3 Plan | pillow | 8.0.0 | CVE-2026-54059 | no | 0.0041 (37th) | 7.5 (v3.1) | 12.3.0 |
| 97 | 3 Plan | pillow | 8.0.0 | CVE-2026-96642 | no | 0.0039 (35th) | 7.1 (v4.0) | 13.0.0 |
| 98 | 3 Plan | pillow | 8.0.0 | CVE-2026-59199 | no | 0.0038 (34th) | 7.5 (v3.1) | 12.3.0 |
| 99 | 3 Plan | pillow | 8.0.0 | CVE-2026-59200 | no | 0.0038 (34th) | 7.5 (v3.1) | 12.3.0 |
| 100 | 3 Plan | pillow | 8.0.0 | CVE-2026-59205 | no | 0.0038 (34th) | 7.5 (v3.1) | 12.3.0 |
| 101 | 3 Plan | pillow | 8.0.0 | CVE-2026-96637 | no | 0.0037 (33rd) | 7.1 (v4.0) | 13.0.0 |
| 102 | 3 Plan | langflow | 1.2.0 | CVE-2026-33760 | no | 0.0035 (31st) | 8.8 (v3.1) | 1.9.0 |
| 103 | 3 Plan | langflow | 1.2.0 | CVE-2026-9205 | no | 0.0030 (24th) | 9.1 (v3.1) | 1.10.1 |
| 104 | 3 Plan | urllib3 | 1.26.5 | CVE-2026-97687 | no | 0.0024 (16th) | 7.6 (v4.0) | 2.8.0 |
| 105 | 4 Monitor | jinja2 | 2.11.2 | CVE-2020-28493 | no | 0.03 (89th) | 5.3 (v3.1) | 2.11.3 |
| 106 | 4 Monitor | django | 3.2.0 | CVE-2022-22818 | no | 0.03 (89th) | 6.1 (v3.1) | 3.2.12 |
| 107 | 4 Monitor | requests | 2.25.0 | CVE-2023-32681 | no | 0.02 (87th) | 6.1 (v3.1) | 2.31.0 |
| 108 | 4 Monitor | django | 3.2.0 | CVE-2021-32052 | no | 0.02 (86th) | 6.1 (v3.1) | 3.2.2 |
| 109 | 4 Monitor | django | 3.2.0 | CVE-2021-45452 | no | 0.02 (85th) | 5.3 (v3.1) | 3.2.11 |
| 110 | 4 Monitor | django | 3.2.0 | CVE-2021-33203 | no | 0.02 (85th) | 4.9 (v3.1) | 3.2.4 |
| 111 | 4 Monitor | pillow | 8.0.0 | CVE-2022-22815 | no | 0.02 (84th) | 6.5 (v3.1) | 9.0.0 |
| 112 | 4 Monitor | django | 3.2.0 | CVE-2026-15830 | no | 0.02 (83rd) | 5.3 (v3.1) | 5.2.17 |
| 113 | 4 Monitor | pillow | 8.0.0 | CVE-2022-22816 | no | 0.02 (82nd) | 6.5 (v3.1) | 9.0.0 |
| 114 | 4 Monitor | django | 3.2.0 | CVE-2024-27351 | no | 0.01 (80th) | 5.3 (v3.1) | 3.2.25 |
| 115 | 4 Monitor | pillow | 8.0.0 | CVE-2021-25292 | no | 0.01 (78th) | 6.5 (v3.1) | 8.1.1 |
| 116 | 4 Monitor | pillow | 8.0.0 | CVE-2020-35655 | no | 0.01 (77th) | 5.4 (v3.1) | 8.1.0 |
| 117 | 4 Monitor | django | 3.2.0 | CVE-2024-24680 | no | 0.01 (76th) | 5.9 (v3.1) | 3.2.24 |
| 118 | 4 Monitor | django | 3.2.0 | CVE-2023-41164 | no | 0.01 (75th) | 5.3 (v3.1) | 3.2.21 |
| 119 | 4 Monitor | pillow | 8.0.0 | CVE-2022-45199 | no | 0.01 (75th) | none | 9.3.0 |
| 120 | 4 Monitor | django | 3.2.0 | CVE-2023-43665 | no | 0.01 (74th) | 5.9 (v3.1) | 3.2.22 |
| 121 | 4 Monitor | urllib3 | 1.26.5 | CVE-2023-43804 | no | 0.01 (72nd) | 5.9 (v3.1) | 1.26.17 |
| 122 | 4 Monitor | pillow | 8.0.0 | CVE-2021-28675 | no | 0.01 (69th) | 5.5 (v3.1) | 8.2.0 |
| 123 | 4 Monitor | urllib3 | 1.26.5 | CVE-2024-37891 | no | 0.01 (68th) | 4.4 (v3.1) | 1.26.19 |
| 124 | 4 Monitor | requests | 2.25.0 | CVE-2024-47081 | no | 0.01 (64th) | 5.3 (v3.1) | 2.32.4 |
| 125 | 4 Monitor | pillow | 8.0.0 | CVE-2024-28219 | no | 0.0099 (64th) | 6.7 (v3.1) | 10.3.0 |
| 126 | 4 Monitor | jinja2 | 2.11.2 | CVE-2024-34064 | no | 0.0097 (63rd) | 5.4 (v3.1) | 3.1.4 |
| 127 | 4 Monitor | jinja2 | 2.11.2 | CVE-2024-22195 | no | 0.0089 (60th) | 5.4 (v3.1) | 3.1.3 |
| 128 | 4 Monitor | django | 3.2.0 | CVE-2025-48432 | no | 0.0082 (58th) | 4.0 (v3.1) | 4.2.22 |
| 129 | 4 Monitor | django | 3.2.0 | CVE-2024-45231 | no | 0.0078 (57th) | 3.7 (v3.1) | 4.2.16 |
| 130 | 4 Monitor | pillow | 8.0.0 | CVE-2021-28678 | no | 0.0073 (55th) | 5.5 (v3.1) | 8.2.0 |
| 131 | 4 Monitor | pillow | 8.0.0 | CVE-2026-112401 | no | 0.0064 (52nd) | 6.9 (v4.0) | 13.0.0 |
| 132 | 4 Monitor | pillow | 8.0.0 | CVE-2026-112394 | no | 0.0060 (50th) | 6.3 (v4.0) | 13.0.0 |
| 133 | 4 Monitor | urllib3 | 1.26.5 | CVE-2023-45803 | no | 0.0059 (49th) | 4.2 (v3.1) | 1.26.18 |
| 134 | 4 Monitor | pillow | 8.0.0 | CVE-2026-112391 | no | 0.0058 (49th) | 6.3 (v4.0) | 13.0.0 |
| 135 | 4 Monitor | pillow | 8.0.0 | CVE-2026-112901 | no | 0.0053 (46th) | 6.9 (v4.0) | 13.0.0 |
| 136 | 4 Monitor | jinja2 | 2.11.2 | CVE-2025-27516 | no | 0.0050 (44th) | 5.4 (v4.0) | 3.1.6 |
| 137 | 4 Monitor | pillow | 8.0.0 | CVE-2026-112899 | no | 0.0050 (44th) | 6.9 (v4.0) | 13.0.0 |
| 138 | 4 Monitor | urllib3 | 1.26.5 | CVE-2025-50181 | no | 0.0049 (44th) | 5.3 (v3.1) | 2.5.0 |
| 139 | 4 Monitor | pillow | 8.0.0 | CVE-2026-128066 | no | 0.0048 (43rd) | none | 13.0.0 |
| 140 | 4 Monitor | flask | 2.0.0 | CVE-2026-27205 | no | 0.0040 (36th) | 2.3 (v4.0) | 3.1.3 |
| 141 | 4 Monitor | urllib3 | 1.26.5 | CVE-2026-44431 | no | 0.0039 (35th) | 5.3 (v3.1) | 2.7.0 |
| 142 | 4 Monitor | langflow | 1.2.0 | CVE-2026-6597 | no | 0.0039 (35th) | 2.7 (v3.1) | no fix available |
| 143 | 4 Monitor | langflow | 1.2.0 | CVE-2026-48520 | no | 0.0037 (33rd) | 6.1 (v3.1) | 1.10.0 |
| 144 | 4 Monitor | django | 3.2.0 | CVE-2026-48587 | no | 0.0036 (32nd) | 3.1 (v3.1) | 5.2.15 |
| 145 | 4 Monitor | pillow | 8.0.0 | CVE-2026-96636 | no | 0.0036 (32nd) | 6.5 (v3.1) | 13.0.0 |
| 146 | 4 Monitor | pillow | 8.0.0 | CVE-2026-96641 | no | 0.0036 (32nd) | 6.5 (v3.1) | 13.0.0 |
| 147 | 4 Monitor | django | 3.2.0 | CVE-2026-48588 | no | 0.0036 (31st) | 3.1 (v3.1) | 5.2.16 |
| 148 | 4 Monitor | langflow | 1.2.0 | CVE-2026-42867 | no | 0.0034 (30th) | 6.5 (v3.1) | 1.9.0 |
| 149 | 4 Monitor | requests | 2.25.0 | CVE-2024-35195 | no | 0.0034 (29th) | 5.6 (v3.1) | 2.32.0 |
| 150 | 4 Monitor | django | 3.2.0 | CVE-2026-53877 | no | 0.0033 (29th) | 4.8 (v3.1) | 5.2.16 |
| 151 | 4 Monitor | pillow | 8.0.0 | CVE-2026-59198 | no | 0.0031 (26th) | 6.5 (v3.1) | 12.3.0 |
| 152 | 4 Monitor | requests | 2.25.0 | CVE-2026-25645 | no | 0.0030 (25th) | 4.4 (v3.1) | 2.33.0 |
| 153 | 4 Monitor | django | 3.2.0 | CVE-2026-8404 | no | 0.0027 (21st) | 3.1 (v3.1) | 5.2.15 |
| 154 | 4 Monitor | django | 3.2.0 | CVE-2026-6873 | no | 0.0024 (16th) | 3.1 (v3.1) | 5.2.15 |
| 155 | 4 Monitor | langflow | 1.2.0 | CVE-2026-6599 | no | 0.0024 (16th) | 6.3 (v3.1) | no fix available |
| 156 | 4 Monitor | langflow | 1.2.0 | CVE-2026-105698 | no | 0.0023 (15th) | 5.4 (v3.1) | 1.10.1 |
| 157 | 4 Monitor | langflow | 1.2.0 | CVE-2026-55423 | no | 0.0022 (13th) | 6.1 (v3.1) | 1.7.0 |
| 158 | 4 Monitor | django | 3.2.0 | CVE-2026-53878 | no | 0.0020 (11th) | 6.1 (v3.1) | 5.2.16 |
| 159 | 4 Monitor | pillow | 8.0.0 | CVE-2026-55798 | no | 0.0019 (9th) | 4.5 (v3.1) | 12.3.0 |
| 160 | 4 Monitor | pillow | 8.0.0 | CVE-2026-42310 | no | 0.0017 (7th) | 5.5 (v3.1) | 12.2.0 |
| 161 | 4 Monitor | langflow | 1.2.0 | CVE-2026-6598 | no | 0.0015 (5th) | 4.3 (v3.1) | 1.9.1 |
| 162 | 4 Monitor | pillow | 8.0.0 | CVE-2026-42308 | no | 0.0011 (1st) | 5.5 (v3.1) | 12.2.0 |
| 163 | 4 Monitor | langflow | 1.2.0 | GHSA-j8f7-x8jm-wmm4 | n/a (no CVE) | n/a (no CVE) | 6.3 (v4.0) | 1.10.3 |
| 164 | 4 Monitor | pillow | 8.0.0 | GHSA-4fx9-vc88-q2xc | n/a (no CVE) | n/a (no CVE) | none | 9.0.0 |
| 165 | 4 Monitor | pillow | 8.0.0 | PYSEC-2023-175 | n/a (no CVE) | n/a (no CVE) | none | 10.0.1 |
