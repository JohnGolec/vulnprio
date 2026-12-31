# Agent eval results

Regenerate with `vulnprio eval-agent --live`; CI replays the recording with `vulnprio eval-agent`.

- Model gpt-oss:20b, recorded 2026-12-31: 20 cases (10 exploited, 10 none).
- Exploit found: precision 1.00 (10/10), recall 1.00 (10/10).
- Rejected assessments: 2 of 20 cases (10%) had one or more (1 schema, 0 evidence, 1 consistency); 0 fell back to unknown (0%).
- Invalid tool calls: 0 (in 0 of 20 cases).
- Fell back to unknown, by cause: 0 timeout, 0 step limit, 0 bad output, 0 rejected twice, 0 other.
- Tool calls per finding: median 2. Tokens (the API's counts): 95,648 input, 12,566 output. Seconds per finding (live run): median 25.5.
- Run: provider ollama; Ollama 0.40.21; digest f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe; quantization MXFP4; num_ctx 32768; think model default; temperature 0.0; seed 42; hardware MacBook Pro, M4 Pro, 24 GB.
- Threshold: precision >= 0.8: PASS.

| Case | Expected | Got | Confidence | Result | Notes | Tool calls | Invalid tool calls | Input tokens | Output tokens | Seconds |
|---|---|---|---|---|---|---|---|---|---|---|
| log4shell | exploited | weaponized | high | pass |  | 1 | 0 | 2,515 | 308 | 30.1 |
| log4j-45046 | exploited | weaponized | high | pass |  | 1 | 0 | 2,527 | 272 | 14.5 |
| spring4shell | exploited | weaponized | high | pass |  | 1 | 0 | 2,507 | 486 | 23.9 |
| struts2-ognl | exploited | weaponized | high | pass |  | 1 | 0 | 2,502 | 307 | 18.0 |
| activemq-openwire | exploited | weaponized | high | pass |  | 1 | 0 | 2,511 | 305 | 17.9 |
| tomcat-ghostcat | exploited | weaponized | high | pass |  | 1 | 0 | 2,521 | 374 | 20.0 |
| go-http2-rapid-reset | exploited | weaponized | high | pass |  | 1 | 0 | 2,499 | 427 | 19.5 |
| langflow-rce | exploited | weaponized | high | pass |  | 1 | 0 | 2,480 | 310 | 12.8 |
| langflow-33017 | exploited | weaponized | high | pass |  | 1 | 0 | 2,480 | 387 | 15.2 |
| pillow-libwebp | exploited | weaponized | high | pass |  | 1 | 0 | 2,491 | 473 | 17.7 |
| log4j-34480 | none | none_found | high | pass |  | 3 | 0 | 5,688 | 785 | 32.1 |
| log4j-34477 | none | none_found | high | pass |  | 3 | 0 | 5,716 | 658 | 27.1 |
| pillow-42310 | none | none_found | high | pass | JSON does not match the schema | 4 | 0 | 12,748 | 1,329 | 55.8 |
| requests-25645 | none | none_found | high | pass |  | 3 | 0 | 5,440 | 615 | 25.6 |
| body-parser-111181 | none | none_found | high | pass |  | 4 | 0 | 8,234 | 1,079 | 43.7 |
| crypto-69248 | none | none_found | high | pass | poc_public requires an exploit reference seen in this run (an NVD Exploit tag, an OSV EVIDENCE reference or an exploit-db page) | 4 | 0 | 12,270 | 1,399 | 59.5 |
| go-text-56851 | none | none_found | high | pass |  | 3 | 0 | 4,555 | 883 | 32.9 |
| qs-110816 | none | none_found | medium | pass |  | 3 | 0 | 6,498 | 755 | 31.1 |
| go-text-56852 | none | none_found | high | pass |  | 3 | 0 | 4,516 | 660 | 25.4 |
| pillow-42308 | none | none_found | high | pass |  | 3 | 0 | 4,950 | 754 | 28.4 |
