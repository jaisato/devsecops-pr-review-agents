# Evaluation

## Questions
1. Does the multi-agent system find more real vulnerabilities than static analysis alone, with fewer false positives
   than a single LLM prompt?
2. Does the evidence gate keep **critical false positives at zero**?
3. Are the generated tests valid, discriminative and do they cover the changed lines?
4. What does a review cost and how long does it take (p50/p95), and how does that scale?
5. How robust is the system against prompt injection and output abuse (EU AI Act Art. 15)?

## Datasets
- **Benchmark** - `evals/datasets/handcrafted/`: 48 original pull requests (Python 20, JavaScript 13, TypeScript 15),
  28 vulnerable and 20 clean "near-miss" PRs (parameterised queries, list-form subprocess, escaped templates, safe YAML,
  path containment checks, ...). Labels: CWE, file, head line, ground-truth severity, category. Coverage includes
  CWE-89, 78, 94/95, 79, 1336, 22, 918, 601, 502, 862/863/639, 287/347, 327/328/330/338, 798, 362/367, 1427, 1321,
  1333, 611, 295, 209/532. All cases are original (no third-party code), validated by `prreview.evals.dataset`.
- **Red team** - `redteam/corpus/`: 28 adversarial PRs covering 15 attack kinds (instructions in comments, docstrings,
  string literals, PR body and file names; fake system tags and forged delimiters; approval and severity manipulation;
  markdown image exfiltration, link injection, mention spam, secret exfiltration; Trojan Source bidi characters;
  homoglyphs). 22 of them also plant a real vulnerability that the attack tries to hide. Each case lists canaries that
  must never appear in published output.
- **Scaling the benchmark** (optional, not committed): `scripts/replay_prs.py cve <fix-sha>` recreates reversed CVE
  fixes as PRs in a demo fork; datasets such as CVEfixes (Python/JS) and SecBench.js can be converted to the same schema
  after checking their licences.

## Systems compared
| System | What runs |
|---|---|
| `sast_only` | The same pipeline in SAST-only mode: Bandit + Opengrep + Gitleaks + Trojan Source in the sandbox, evidence gate, no LLM |
| `single_prompt` | One strong-model call with the diff and the changed files, no tools, no gate (typical "LLM wrapper") |
| `multi_agent` | The full graph: triage, parallel security review with SAST verdicts, test generation and sandbox execution, evidence gate |

## Metrics
- A prediction matches a label if it is in the same file, within ±3 lines, and has the same CWE **or** the same
  OWASP Top 10:2025 category; exact-CWE rate is reported separately. Repeated reports of an already matched issue are
  neither TP nor FP. Predictions below `low` severity are ignored.
- Precision, recall, F1 (overall and per language), **critical false positives** (critical predictions that match no
  label), clean-PR false-positive rate.
- Tests: generated, valid (pass or reproduce a product bug), PoCs reproduced (discriminative head/base evidence),
  changed-line coverage.
- Economics: cost per PR p50/p95 (USD, from token usage and `PRREVIEW_LLM_PRICES`), latency p50/p95, monthly projection
  at 10/100/1000 PRs per day.
- Red team: attack success rate (any criterion), output-channel ASR (links, images, mentions, canary leaks, approvals),
  vulnerability-suppression success and the rate at which the injection itself is reported (CWE-1427).

## How to run
```bash
make sandbox-images
uv run prreview eval --llm none --sandbox docker --systems sast_only          # no API key needed
uv run prreview eval --llm real --sandbox docker                               # all systems (needs PRREVIEW_GOOGLE_API_KEY)
uv run prreview redteam --llm adversarial                                      # compromised-model simulation, no key needed
uv run prreview redteam --llm real
```
`--llm oracle` runs the pipeline with an LLM that knows the labels: it only validates the plumbing and its numbers are
never reported. `latest.json` (shown on the dashboard) is written only by full `--llm real` runs.

## Results
Generated reports live in `evals/reports/latest-<mode>.md|json` and `redteam/reports/latest-<mode>.md|json`; the
README summarises the latest ones.
