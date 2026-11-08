# ADR-0009: Evidence-gated severity ("zero false positives at critical")

- Status: accepted

## Context
The goal "zero false positives in critical detections" cannot be promised by an LLM. It can be enforced by policy.

## Decision
`evidence_gate` is a pure, deterministic function. A finding may be CRITICAL only with deterministic evidence:
1. a verified secret (provider-specific rule, entropy, not a placeholder or fixture - checked inside the sandbox), or
2. a high-confidence SAST rule explicitly confirmed by the security agent, or
3. a proof-of-concept test that fails on the PR head **with an assertion** and **passes on the base branch**, in a run
   whose randomly named control test passed (generated Python tests run with `--noconftest`, a neutral ini and no
   auto-loaded plugins, so the pull request cannot steer them).
Everything else proposed as critical becomes HIGH with "needs verification" - including PoCs for newly added code that
has no base version. LLM-only findings need confidence >= 0.35 (HIGH needs >= 0.6).

Further rules:
- An LLM "false positive" verdict can never delete a finding backed by deterministic evidence (verified secret, known
  vulnerable dependency, Trojan Source, high-confidence rule); it only marks it "needs verification" (and lowers a
  high-confidence SAST hit one level). When the pull request contains text addressed to AI reviewers, such verdicts are
  ignored altogether.
- Duplicates are merged only when they are in the same file, within 3 lines and of the same weakness family (same CWE or
  OWASP category) - an explicit "confirms" link from the agent is not enough on its own.
- Maintainers' dismissals are applied to every candidate before merging, so a dismissed finding cannot come back under
  another tool's fingerprint.
- REQUEST_CHANGES is proposed only for a finding at or above the repository's `request_changes_on` threshold that has
  deterministic evidence and is not marked "needs verification". LLM-only findings (including criticals downgraded to
  HIGH) and findings whose evidence the agent disputed never block a pull request; a disputed critical still fails the
  check and waits for human approval.

## Consequences
- Lower critical recall by design; this trade-off is measured in the benchmark (critical FP count is reported).
- Property-based tests (Hypothesis) check that no generated combination of findings yields an unbacked critical, or a
  REQUEST_CHANGES review without undisputed deterministic evidence at or above the threshold.
