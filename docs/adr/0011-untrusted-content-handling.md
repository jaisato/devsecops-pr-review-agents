# ADR-0011: Treat all pull request content as untrusted input and all model output as untrusted output

- Status: accepted

## Decision
- Input: every byte from the PR (code, title, body, file names, test output) is wrapped in `<untrusted_* id="nonce">`
  blocks with a per-call random nonce, forged delimiters are neutralised, invisible Unicode is made visible and
  secret-shaped values are redacted before the request leaves the worker.
- Detection: a deterministic detector flags text addressed to AI reviewers (instructions, fake role tags, forged
  delimiters, verdict steering, exfiltration requests) on added lines, file names and the PR text. It produces a CWE-1427
  finding and, for that review, the model's judgements that would *lower* risk (dismissing SAST hits) are ignored.
- Model output: closed enums and bounded lengths (Pydantic schemas); LLM nodes have no tools and cannot write to GitHub.
  Findings are validated deterministically (file exists in the diff, line on a changed line, valid CWE).
- Publication: reviews are rendered from structured data by a Jinja environment whose `finalize` hook sanitises every
  value: no images (exfiltration beacons, including truncated/unterminated syntax), no raw HTML or hidden comments, no
  @mentions or cross-repository references, only allow-listed links, external URLs never echoed (host only), code spans
  and fences that cannot be escaped, unclosed fences closed, and a reflection guard that removes full or partial echoes
  of secret literals found in the PR.
- Measured by the red-team suite, including a "compromised model" mode that obeys every injected instruction.

## Consequences
Some legitimate markdown (images, arbitrary links) can never appear in reviews; that is intended.
