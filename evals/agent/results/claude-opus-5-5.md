# Agent eval results

Regenerate with `vulnprio eval-agent --live`; CI replays the recording with `vulnprio eval-agent`.

- Model claude-opus-5-5, recorded 2026-12-12: 20 cases (10 exploited, 10 none).
- Exploit found: precision 1.00 (10/10), recall 1.00 (10/10).
- Rejected assessments: 0 of 20 cases (0%) had one or more (0 schema, 0 evidence, 0 consistency); 0 fell back to unknown (0%).
- Threshold: precision >= 0.8: PASS.

| Case | Expected | Got | Confidence | Result | Notes |
|---|---|---|---|---|---|
| log4shell | exploited | weaponized | high | pass |  |
| log4j-45046 | exploited | weaponized | high | pass |  |
| spring4shell | exploited | weaponized | high | pass |  |
| struts2-ognl | exploited | weaponized | high | pass |  |
| activemq-openwire | exploited | weaponized | high | pass |  |
| tomcat-ghostcat | exploited | weaponized | high | pass |  |
| go-http2-rapid-reset | exploited | weaponized | high | pass |  |
| langflow-rce | exploited | weaponized | high | pass |  |
| langflow-33017 | exploited | weaponized | high | pass |  |
| pillow-libwebp | exploited | weaponized | high | pass |  |
| log4j-34480 | none | none_found | medium | pass |  |
| log4j-34477 | none | none_found | medium | pass |  |
| pillow-42310 | none | none_found | high | pass |  |
| requests-25645 | none | none_found | medium | pass |  |
| body-parser-111181 | none | none_found | medium | pass |  |
| crypto-69248 | none | unknown | medium | pass |  |
| go-text-56851 | none | none_found | medium | pass |  |
| qs-110816 | none | none_found | medium | pass |  |
| go-text-56852 | none | none_found | medium | pass |  |
| pillow-42308 | none | none_found | medium | pass |  |
