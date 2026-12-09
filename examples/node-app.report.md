# Vulnerability report: node-app.spdx.json

Generated 2026-12-09 18:13 UTC by vulnprio 0.1.0 from SPDX JSON input.

## Summary

- **Components:** 70 scanned, 1 skipped (1 no package URL)
- **Findings:** 49 (49 with a fix available)
- **By tier:** 1 Fix now: **0** · 2 Fix soon: **4** · 3 Plan: **18** · 4 Monitor: **27**
- **Explanations:** template text for all 10 (LLM not used)
- **Thresholds:** EPSS ≥ 0.1 or percentile ≥ 0.95 (tier 2); CVSS ≥ 7.0 (tier 3)

| Source | Status | As of | Version | Notes |
|---|---|---|---|---|
| OSV.dev | ok | 2026-12-04 20:42 UTC |  |  |
| FIRST EPSS | ok | 2026-12-09 17:45 UTC | scores dated 2026-12-09 |  |
| CISA KEV | ok | 2026-12-09 17:04 UTC | catalog 2026.12.08 |  |

## Top findings

| # | Tier | Package | Installed | Vulnerability | KEV | EPSS (pctl) | CVSS | Fixed in | Reason |
|---|---|---|---|---|---|---|---|---|---|
| 1 | 2 Fix soon | lodash | 4.17.20 | CVE-2021-23337 | no | 0.20 (97th) | 7.2 (v3.1) | 4.17.21 | EPSS 0.20 (97th percentile) |
| 2 | 2 Fix soon | qs | 6.7.0 | CVE-2022-24999 | no | 0.20 (97th) | 7.5 (v3.1) | 6.7.3 | EPSS 0.20 (97th percentile) |
| 3 | 2 Fix soon | axios | 0.21.1 | CVE-2026-44492 | no | 0.12 (96th) | 8.6 (v3.1) | 0.32.0 | EPSS 0.12 (96th percentile) |
| 4 | 2 Fix soon | axios | 0.21.1 | CVE-2021-3749 | no | 0.08 (95th) | 7.5 (v3.1) | 0.21.2 | EPSS 95th percentile (probability 0.08) |
| 5 | 3 Plan | axios | 0.21.1 | CVE-2026-44496 | no | 0.05 (92nd) | 7.5 (v3.1) | 0.32.0 | CVSS 7.5 (High, v3.1) |
| 6 | 3 Plan | minimist | 1.2.5 | CVE-2021-44906 | no | 0.04 (91st) | 9.8 (v3.1) | 1.2.6 | CVSS 9.8 (Critical, v3.1) |
| 7 | 3 Plan | lodash | 4.17.20 | CVE-2026-4800 | no | 0.03 (88th) | 8.1 (v3.1) | 4.18.0 | CVSS 8.1 (High, v3.1) |
| 8 | 3 Plan | axios | 0.21.1 | CVE-2026-25639 | no | 0.02 (86th) | 7.5 (v3.1) | 0.30.3 | CVSS 7.5 (High, v3.1) |
| 9 | 3 Plan | node-fetch | 2.6.0 | CVE-2022-0235 | no | 0.01 (79th) | 8.8 (v3.0) | 2.6.7 | CVSS 8.8 (High, v3.0) |
| 10 | 3 Plan | body-parser | 1.19.0 | CVE-2024-45590 | no | 0.0095 (62nd) | 7.5 (v3.1) | 1.20.3 | CVSS 7.5 (High, v3.1) |

## Explanations

### 1. CVE-2021-23337 in lodash 4.17.20 (Fix soon)

**Why it matters:** EPSS estimates a 0.20 probability of exploitation in the next 30 days (97th percentile of all scored CVEs). Advisory: Command Injection in lodash

**Recommended action:** Upgrade lodash from 4.17.20 to 4.17.21.

_Template text (LLM disabled with --no-llm)_ · Advisory: GHSA-35jh-r3h4-6jhm <https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm>

### 2. CVE-2022-24999 in qs 6.7.0 (Fix soon)

**Why it matters:** EPSS estimates a 0.20 probability of exploitation in the next 30 days (97th percentile of all scored CVEs). Advisory: qs vulnerable to Prototype Pollution

**Recommended action:** Upgrade qs from 6.7.0 to 6.7.3.

_Template text (LLM disabled with --no-llm)_ · Advisory: GHSA-hrpp-h998-j3pp <https://osv.dev/vulnerability/GHSA-hrpp-h998-j3pp>

### 3. CVE-2026-44492 in axios 0.21.1 (Fix soon)

**Why it matters:** EPSS estimates a 0.12 probability of exploitation in the next 30 days (96th percentile of all scored CVEs). Advisory: axios's shouldBypassProxy does not recognize IPv4-mapped IPv6 addresses, allowing NO\_PROXY bypass (incomplete fix for CVE-2025-62718)

**Recommended action:** Upgrade axios from 0.21.1 to 0.32.0.

_Template text (LLM disabled with --no-llm)_ · Advisory: GHSA-pjwm-pj3p-43mv <https://osv.dev/vulnerability/GHSA-pjwm-pj3p-43mv>

### 4. CVE-2021-3749 in axios 0.21.1 (Fix soon)

**Why it matters:** EPSS estimates a 0.08 probability of exploitation in the next 30 days (95th percentile of all scored CVEs). Advisory: axios Inefficient Regular Expression Complexity vulnerability

**Recommended action:** Upgrade axios from 0.21.1 to 0.21.2.

_Template text (LLM disabled with --no-llm)_ · Advisory: GHSA-cph5-m8f7-6c5x <https://osv.dev/vulnerability/GHSA-cph5-m8f7-6c5x>

### 5. CVE-2026-44496 in axios 0.21.1 (Plan)

**Why it matters:** CVSS 7.5 (High): serious if exploited, though exploitation is not predicted to be likely (EPSS 0.05). Advisory: Axios: Regular Expression Denial of Service (ReDoS) via Cookie Name Injection

**Recommended action:** Upgrade axios from 0.21.1 to 0.32.0.

_Template text (LLM disabled with --no-llm)_ · Advisory: GHSA-hfxv-24rg-xrqf <https://osv.dev/vulnerability/GHSA-hfxv-24rg-xrqf>

### 6. CVE-2021-44906 in minimist 1.2.5 (Plan)

**Why it matters:** CVSS 9.8 (Critical): serious if exploited, though exploitation is not predicted to be likely (EPSS 0.04). Advisory: Prototype Pollution in minimist

**Recommended action:** Upgrade minimist from 1.2.5 to 1.2.6.

_Template text (LLM disabled with --no-llm)_ · Advisory: GHSA-xvch-5gv4-984h <https://osv.dev/vulnerability/GHSA-xvch-5gv4-984h>

### 7. CVE-2026-4800 in lodash 4.17.20 (Plan)

**Why it matters:** CVSS 8.1 (High): serious if exploited, though exploitation is not predicted to be likely (EPSS 0.03). Advisory: lodash vulnerable to Code Injection via \`\_.template\` imports key names

**Recommended action:** Upgrade lodash from 4.17.20 to 4.18.0.

_Template text (LLM disabled with --no-llm)_ · Advisory: GHSA-r5fr-rjxr-66jc <https://osv.dev/vulnerability/GHSA-r5fr-rjxr-66jc>

### 8. CVE-2026-25639 in axios 0.21.1 (Plan)

**Why it matters:** CVSS 7.5 (High): serious if exploited, though exploitation is not predicted to be likely (EPSS 0.02). Advisory: Axios is Vulnerable to Denial of Service via \_\_proto\_\_ Key in mergeConfig

**Recommended action:** Upgrade axios from 0.21.1 to 0.30.3.

_Template text (LLM disabled with --no-llm)_ · Advisory: GHSA-43fc-jf86-j433 <https://osv.dev/vulnerability/GHSA-43fc-jf86-j433>

### 9. CVE-2022-0235 in node-fetch 2.6.0 (Plan)

**Why it matters:** CVSS 8.8 (High): serious if exploited, though exploitation is not predicted to be likely (EPSS 0.01). Advisory: node-fetch forwards secure headers to untrusted sites

**Recommended action:** Upgrade node-fetch from 2.6.0 to 2.6.7.

_Template text (LLM disabled with --no-llm)_ · Advisory: GHSA-r683-j2x4-v87g <https://osv.dev/vulnerability/GHSA-r683-j2x4-v87g>

### 10. CVE-2024-45590 in body-parser 1.19.0 (Plan)

**Why it matters:** CVSS 7.5 (High): serious if exploited, though exploitation is not predicted to be likely (EPSS 0.0095). Advisory: body-parser vulnerable to denial of service when url encoding is enabled

**Recommended action:** Upgrade body-parser from 1.19.0 to 1.20.3.

_Template text (LLM disabled with --no-llm)_ · Advisory: GHSA-qwcr-r2fm-qrc7 <https://osv.dev/vulnerability/GHSA-qwcr-r2fm-qrc7>

## All other findings

| # | Tier | Package | Installed | Vulnerability | KEV | EPSS (pctl) | CVSS | Fixed in |
|---|---|---|---|---|---|---|---|---|
| 11 | 3 Plan | path-to-regexp | 0.1.7 | CVE-2024-45296 | no | 0.0093 (62nd) | 7.5 (v3.1) | 0.1.13 |
| 12 | 3 Plan | axios | 0.21.1 | CVE-2026-42033 | no | 0.0089 (61st) | 7.4 (v3.1) | 0.31.1 |
| 13 | 3 Plan | axios | 0.21.1 | CVE-2026-44495 | no | 0.0085 (59th) | 7.0 (v3.1) | 0.31.1 |
| 14 | 3 Plan | axios | 0.21.1 | CVE-2026-42039 | no | 0.0080 (58th) | 7.5 (v3.1) | 0.31.1 |
| 15 | 3 Plan | axios | 0.21.1 | CVE-2025-27152 | no | 0.0079 (57th) | 7.7 (v4.0) | 0.30.0 |
| 16 | 3 Plan | path-to-regexp | 0.1.7 | CVE-2024-52798 | no | 0.0078 (57th) | 7.5 (v3.1) | 0.1.12 |
| 17 | 3 Plan | axios | 0.21.1 | CVE-2026-42043 | no | 0.0072 (55th) | 7.2 (v3.1) | 0.31.1 |
| 18 | 3 Plan | axios | 0.21.1 | CVE-2026-44487 | no | 0.0068 (54th) | 8.2 (v4.0) | 0.32.0 |
| 19 | 3 Plan | body-parser | 1.19.0 | CVE-2026-111181 | no | 0.0055 (47th) | 7.5 (v3.1) | 1.20.9 |
| 20 | 3 Plan | axios | 0.21.1 | CVE-2026-44486 | no | 0.0055 (47th) | 7.5 (v3.1) | 0.32.0 |
| 21 | 3 Plan | jsonwebtoken | 8.5.1 | CVE-2022-23539 | no | 0.0053 (46th) | 8.1 (v3.1) | 9.0.0 |
| 22 | 3 Plan | axios | 0.21.1 | CVE-2026-42035 | no | 0.0041 (38th) | 7.4 (v3.1) | 0.31.1 |
| 23 | 4 Monitor | lodash | 4.17.20 | CVE-2020-28500 | no | 0.07 (94th) | 5.3 (v3.1) | 4.17.21 |
| 24 | 4 Monitor | axios | 0.21.1 | CVE-2026-40175 | no | 0.02 (83rd) | 4.8 (v3.1) | 0.31.0 |
| 25 | 4 Monitor | lodash | 4.17.20 | CVE-2025-13465 | no | 0.01 (79th) | 6.5 (v3.1) | 4.17.23 |
| 26 | 4 Monitor | node-fetch | 2.6.0 | CVE-2020-15168 | no | 0.01 (78th) | 2.6 (v3.1) | 2.6.1 |
| 27 | 4 Monitor | axios | 0.21.1 | CVE-2025-62718 | no | 0.01 (70th) | 4.8 (v3.1) | 0.31.0 |
| 28 | 4 Monitor | jsonwebtoken | 8.5.1 | CVE-2022-23541 | no | 0.0082 (58th) | 5.0 (v3.1) | 9.0.0 |
| 29 | 4 Monitor | express | 4.17.1 | CVE-2024-29041 | no | 0.0078 (57th) | 6.1 (v3.1) | 4.19.2 |
| 30 | 4 Monitor | cookie | 0.4.0 | CVE-2024-47764 | no | 0.0074 (56th) | none | 0.7.0 |
| 31 | 4 Monitor | axios | 0.21.1 | CVE-2023-45857 | no | 0.0072 (55th) | 6.5 (v3.1) | 0.28.0 |
| 32 | 4 Monitor | serve-static | 1.14.1 | CVE-2024-43800 | no | 0.0063 (51st) | 5.0 (v3.1) | 1.16.0 |
| 33 | 4 Monitor | axios | 0.21.1 | CVE-2026-42041 | no | 0.0061 (51st) | 4.8 (v3.1) | 0.31.1 |
| 34 | 4 Monitor | jsonwebtoken | 8.5.1 | CVE-2022-23540 | no | 0.0058 (49th) | 6.4 (v3.1) | 9.0.0 |
| 35 | 4 Monitor | send | 0.17.1 | CVE-2024-43799 | no | 0.0054 (47th) | 5.0 (v3.1) | 0.19.0 |
| 36 | 4 Monitor | qs | 6.7.0 | CVE-2026-2391 | no | 0.0053 (46th) | 3.7 (v3.1) | 6.14.2 |
| 37 | 4 Monitor | express | 4.17.1 | CVE-2024-43796 | no | 0.0048 (43rd) | 5.0 (v3.1) | 4.20.0 |
| 38 | 4 Monitor | qs | 6.7.0 | CVE-2025-15284 | no | 0.0046 (42nd) | 3.7 (v3.1) | 6.14.1 |
| 39 | 4 Monitor | qs | 6.7.0 | CVE-2026-110816 | no | 0.0042 (38th) | 5.3 (v3.1) | 6.16.1 |
| 40 | 4 Monitor | qs | 6.7.0 | CVE-2026-82417 | no | 0.0039 (35th) | 5.3 (v3.1) | 6.16.0 |
| 41 | 4 Monitor | body-parser | 1.19.0 | CVE-2026-12590 | no | 0.0037 (33rd) | 3.7 (v3.1) | 1.20.6 |
| 42 | 4 Monitor | axios | 0.21.1 | CVE-2026-67316 | no | 0.0036 (32nd) | 6.3 (v4.0) | 0.33.0 |
| 43 | 4 Monitor | axios | 0.21.1 | CVE-2026-42034 | no | 0.0034 (29th) | 5.3 (v3.1) | 0.31.1 |
| 44 | 4 Monitor | axios | 0.21.1 | CVE-2026-42036 | no | 0.0034 (29th) | 5.3 (v3.1) | 0.31.1 |
| 45 | 4 Monitor | axios | 0.21.1 | CVE-2026-42038 | no | 0.0033 (28th) | 6.8 (v3.1) | 0.31.1 |
| 46 | 4 Monitor | axios | 0.21.1 | CVE-2026-44490 | no | 0.0028 (22nd) | 4.8 (v3.1) | 0.32.0 |
| 47 | 4 Monitor | axios | 0.21.1 | CVE-2026-67319 | no | 0.0023 (15th) | 6.3 (v4.0) | 0.33.0 |
| 48 | 4 Monitor | axios | 0.21.1 | CVE-2026-42040 | no | 0.0019 (10th) | 3.7 (v3.1) | 0.31.1 |
| 49 | 4 Monitor | axios | 0.21.1 | CVE-2026-42042 | no | 0.0019 (9th) | 5.4 (v3.1) | 0.31.1 |
