# Benchmark report (none LLM)

Generated 2026-11-08T15:27:19+00:00 on 48 cases (evals/datasets/handcrafted). Models: none. Sandbox: docker (runc).

| System | Cases | Errors | Precision | Recall | F1 | Critical FPs | Clean-PR FP rate | Cost/PR mean | Cost/PR p95 | Latency p50 | Latency p95 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| sast_only | 48 | 0 | 0.43 | 0.45 | 0.44 | 0 | 0.25 | $0.0000 | $0.0000 | 12.6s | 17.8s |

Errored cases (the system could not run as designed: crash, skipped SAST, failed test job or LLM error) count as missing every label; they add no prediction and are left out of the clean-PR FP rate, cost and latency.
