# Agent model comparison

Each recording in `recordings/`, replayed offline with `vulnprio eval-agent --compare`. One run per model. Tokens are the API's own counts; seconds come from the live run. n/a: the recording does not have it.

20 cases: 10 exploited, 10 none.

| Model | Provider | Recorded | Precision | Recall | Rejected assessments (schema/evidence/consistency) | Invalid tool calls | Fell back to unknown (timeout/step limit/bad output/rejected twice/other) | Tool calls per finding (median) | Input tokens | Output tokens | Seconds per finding (median) | Notes |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| claude-opus-5-5 | anthropic | 2026-12-12 | 1.00 (10/10) | 1.00 (10/10) | 0 cases (0/0/0) | 0 | 0 (0/0/0/0/0) | 1.5 | n/a | n/a | n/a |  |
| gpt-oss:20b | ollama | 2026-12-31 | 1.00 (10/10) | 1.00 (10/10) | 2 cases (1/0/1) | 0 | 0 (0/0/0/0/0) | 2 | 95,648 | 12,566 | 25.5 |  |
| qwen3.5:9b | ollama | 2026-12-31 | 1.00 (10/10) | 1.00 (10/10) | 1 cases (0/0/1) | 0 | 3 (0/0/3/0/0) | 2 | 114,634 | 15,723 | 31.1 |  |

## Runs

| Model | Ollama | digest | quantization | num_ctx | think | temperature | seed | hardware |
|---|---|---|---|---|---|---|---|---|
| claude-opus-5-5 | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a |
| gpt-oss:20b | 0.40.21 | f38aa0c53da5 | MXFP4 | 32768 | model default | 0.0 | 42 | MacBook Pro, M4 Pro, 24 GB |
| qwen3.5:9b | 0.40.21 | d63f830f28d5 | nvfp4 | 32768 | model default | 0.0 | 42 | MacBook Pro, M4 Pro, 24 GB |

## Cases where the models disagree

| Case | Expected | claude-opus-5-5 | gpt-oss:20b | qwen3.5:9b |
|---|---|---|---|---|
| crypto-69248 | none | unknown | none_found | none_found |
| go-text-56851 | none | none_found | none_found | unknown |
| qs-110816 | none | none_found | none_found | unknown |
| go-text-56852 | none | none_found | none_found | unknown |
