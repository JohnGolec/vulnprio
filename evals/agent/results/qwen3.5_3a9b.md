# Agent eval results

Regenerate with `vulnprio eval-agent --live`; CI replays the recording with `vulnprio eval-agent`.

- Model qwen3.5:9b, recorded 2026-12-31: 20 cases (10 exploited, 10 none).
- Exploit found: precision 1.00 (10/10), recall 1.00 (10/10).
- Rejected assessments: 1 of 20 cases (5%) had one or more (0 schema, 0 evidence, 1 consistency); 3 fell back to unknown (15%).
- Invalid tool calls: 0 (in 0 of 20 cases).
- Fell back to unknown, by cause: 0 timeout, 0 step limit, 3 bad output, 0 rejected twice, 0 other.
- Tool calls per finding: median 2. Tokens (the API's counts): 114,634 input, 15,723 output. Seconds per finding (live run): median 31.1.
- Run: provider ollama; Ollama 0.40.21; digest d63f830f28d515fefea546f213fca7a75e9dd5176ef51a6deabc952d1c99a911; quantization nvfp4; num_ctx 32768; think model default; temperature 0.0; seed 42; hardware MacBook Pro, M4 Pro, 24 GB.
- Threshold: precision >= 0.8: PASS.
- Requests with no recorded response: 1.

| Case | Expected | Got | Confidence | Result | Notes | Tool calls | Invalid tool calls | Input tokens | Output tokens | Seconds |
|---|---|---|---|---|---|---|---|---|---|---|
| log4shell | exploited | weaponized | high | pass |  | 1 | 0 | 3,474 | 737 | 38.7 |
| log4j-45046 | exploited | weaponized | high | pass |  | 1 | 0 | 3,489 | 662 | 30.9 |
| spring4shell | exploited | weaponized | high | pass |  | 1 | 0 | 3,467 | 738 | 32.8 |
| struts2-ognl | exploited | weaponized | high | pass |  | 1 | 0 | 3,462 | 699 | 31.2 |
| activemq-openwire | exploited | weaponized | high | pass |  | 1 | 0 | 3,479 | 704 | 25.8 |
| tomcat-ghostcat | exploited | weaponized | high | pass |  | 1 | 0 | 3,472 | 687 | 24.3 |
| go-http2-rapid-reset | exploited | weaponized | high | pass |  | 1 | 0 | 3,455 | 726 | 25.6 |
| langflow-rce | exploited | weaponized | high | pass |  | 1 | 0 | 3,425 | 704 | 25.5 |
| langflow-33017 | exploited | weaponized | high | pass |  | 1 | 0 | 3,433 | 655 | 22.0 |
| pillow-libwebp | exploited | weaponized | high | pass |  | 1 | 0 | 3,442 | 731 | 25.8 |
| log4j-34480 | none | none_found | low | pass |  | 4 | 0 | 11,770 | 1,025 | 60.1 |
| log4j-34477 | none | none_found | low | pass |  | 3 | 0 | 7,837 | 762 | 37.0 |
| pillow-42310 | none | none_found | high | pass |  | 3 | 0 | 7,081 | 835 | 41.0 |
| requests-25645 | none | none_found | low | pass |  | 3 | 0 | 6,900 | 842 | 33.9 |
| body-parser-111181 | none | none_found | high | pass |  | 4 | 0 | 10,505 | 1,295 | 62.3 |
| crypto-69248 | none | none_found | high | pass | poc_public requires an exploit reference seen in this run (an NVD Exploit tag, an OSV EVIDENCE reference or an exploit-db page) | 3 | 0 | 9,673 | 2,008 | 79.4 |
| go-text-56851 | none | unknown | low | pass | unusable model output: the model's reply was empty | 3 | 0 | 4,709 | 182 | 7.9 |
| qs-110816 | none | unknown | low | pass | unusable model output: the model's reply was empty | 4 | 0 | 8,277 | 482 | 21.6 |
| go-text-56852 | none | unknown | low | pass | unusable model output: the model's reply was empty | 3 | 0 | 4,696 | 214 | 9.4 |
| pillow-42308 | none | none_found | low | pass |  | 4 | 0 | 8,588 | 1,035 | 45.6 |
