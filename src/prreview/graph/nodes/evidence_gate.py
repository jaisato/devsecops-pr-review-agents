"""Evidence gate: the deterministic policy that decides final severities and the verdict.

Policy (documented in docs/adr/0009-evidence-gated-severity.md):
* CRITICAL requires deterministic evidence:
  - a verified secret (provider-specific pattern, entropy, not a placeholder/fixture), or
  - a high-confidence SAST rule that the security agent explicitly confirmed, or
  - a proof-of-concept test that fails on head with an assertion and either passes on
    base or is classified as a product bug by the sandbox agent.
  Anything else proposed as critical is downgraded to HIGH and marked "needs verification".
* LLM-only findings need confidence >= 0.35 to be reported; HIGH needs >= 0.6.
* Static findings judged false positive by the agent are dropped unless the rule is
  high-confidence, in which case they are kept one level lower for human verification.
* REQUEST_CHANGES is proposed only for findings at or above the repository threshold that have
  deterministic evidence and are not marked "needs verification".
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from langgraph.runtime import Runtime

from prreview.domain.fingerprint import compute_fingerprint, finding_key, short_id
from prreview.domain.models import (
    CheckConclusion,
    Evidence,
    EvidenceKind,
    ExploitHypothesis,
    Finding,
    FindingSource,
    Location,
    ReviewEvent,
    Severity,
)
from prreview.domain.owasp import owasp_for_cwes
from prreview.graph.context import ReviewContext
from prreview.graph.state import ReviewDecision, ReviewState, TestVerdict
from prreview.repo_config import RepoConfig

MIN_LLM_CONFIDENCE = 0.35
MIN_HIGH_CONFIDENCE = 0.6
MERGE_DISTANCE = 3


def _with_evidence(finding: Finding, evidence: Iterable[Evidence]) -> Finding:
    existing = {(e.kind, e.ref, e.detail) for e in finding.evidence}
    merged = [*finding.evidence, *(e for e in evidence if (e.kind, e.ref, e.detail) not in existing)]
    return finding.model_copy(update={"evidence": merged})


def apply_static_verdicts(static: list[Finding], verdicts: dict[str, Any]) -> list[Finding]:
    out: list[Finding] = []
    for original in static:
        finding = original
        verdict = (verdicts.get(finding.id) or {}).get("verdict")
        if verdict == "false_positive":
            # The model may question a deterministic finding, never delete it.
            if finding.has_deterministic_evidence:
                kinds = {e.kind for e in finding.evidence}
                downgrade = kinds == {EvidenceKind.SAST_HIGH_CONFIDENCE}
                out.append(
                    finding.model_copy(
                        update={
                            "severity": finding.severity.downgraded() if downgrade else finding.severity,
                            "needs_verification": True,
                        }
                    )
                )
            continue
        if verdict == "true_positive":
            finding = _with_evidence(
                finding,
                [
                    Evidence(
                        kind=EvidenceKind.LLM_CONFIRMED_SAST,
                        detail="security agent judged it a true positive",
                        ref=finding.id,
                    )
                ],
            )
        out.append(finding)
    return out


def attach_poc_evidence(
    findings: list[Finding],
    hypotheses: list[ExploitHypothesis],
    tests: list[Any],
    verdicts: dict[str, TestVerdict],
    base_results: dict[str, str],
) -> list[Finding]:
    by_hyp = {t.hypothesis_id: t for t in tests if getattr(t, "hypothesis_id", None)}
    hyp_by_finding = {h.finding_id: h for h in hypotheses}
    out: list[Finding] = []
    for original in findings:
        finding = original
        hyp = hyp_by_finding.get(finding.id)
        test = by_hyp.get(hyp.id) if hyp else None
        verdict = verdicts.get(test.id) if test else None
        if (
            test
            and verdict
            and verdict.verdict == "product_bug"
            and verdict.failure_kinds == ["assertion"]
            and base_results.get(test.id) == "passed"
        ):
            detail = f"PoC test {test.path} fails with an assertion on the PR head and passes on the base branch"
            finding = _with_evidence(
                finding, [Evidence(kind=EvidenceKind.POC_REPRODUCED, detail=detail, ref=test.path)]
            )
        out.append(finding)
    return out


def functional_bug_findings(
    tests: list[Any], verdicts: dict[str, TestVerdict], base_results: dict[str, str]
) -> list[Finding]:
    """Functional tests that expose a regression become correctness findings (never critical)."""
    out: list[Finding] = []
    for test in tests:
        verdict = verdicts.get(test.id)
        if test.purpose.value != "functional" or verdict is None or verdict.verdict != "product_bug":
            continue
        path, _, symbol = test.target_symbol.partition("::")
        regression = base_results.get(test.id) == "passed"
        finding = Finding(
            id=f"sbx:{short_id(test.id)}",
            source=FindingSource.SANDBOX,
            tool="sandbox-agent",
            rule_id="functional-test-failure",
            title=f"Generated test fails for `{symbol}`" + (" (regression: passes on base)" if regression else ""),
            description=verdict.explanation or "A generated functional test fails against the pull request head.",
            severity=Severity.MEDIUM,
            confidence=max(verdict.confidence, 0.8 if regression else 0.0),
            cwe=[],
            location=Location(path=path, start_line=1),
            remediation=f"Inspect the failing test `{test.path}` attached to this review.",
            evidence=[
                Evidence(
                    kind=EvidenceKind.POC_REPRODUCED,
                    detail=f"test {test.path} fails on head" + (" and passes on base" if regression else ""),
                    ref=test.path,
                )
            ],
        )
        finding.fingerprint = compute_fingerprint(finding, identity=symbol)
        out.append(finding)
    return out


def same_weakness(a: Finding, b: Finding) -> bool:
    if set(a.cwe) & set(b.cwe):
        return True
    return bool(set(owasp_for_cwes(a.cwe)) & set(owasp_for_cwes(b.cwe)))


def same_location(a: Finding, b: Finding, distance: int = MERGE_DISTANCE) -> bool:
    if a.location.path != b.location.path:
        return False
    a_lo, a_hi = a.location.start_line - distance, a.location.last_line + distance
    return a_lo <= b.location.last_line and b.location.start_line <= a_hi and same_weakness(a, b)


def same_dependency(a: Finding, b: Finding) -> bool:
    """Neighbours in a manifest share a CWE but each needs its own upgrade, so only one package merges."""
    return a.source is not FindingSource.SCA or b.source is not FindingSource.SCA or a.snippet == b.snippet


def merge_duplicates(findings: list[Finding]) -> list[Finding]:
    """Merge findings for the same issue (explicit confirmation, or same file + CWE nearby)."""
    findings = sorted(findings, key=lambda f: (f.source is not FindingSource.LLM, -f.severity.rank, -f.confidence))
    merged: list[Finding] = []
    absorbed: set[str] = set()
    for finding in findings:
        if finding.id in absorbed:
            continue
        group = [finding]
        for other in findings:
            if other.id == finding.id or other.id in absorbed:
                continue
            if not same_location(finding, other) or not same_dependency(finding, other):
                continue
            related = other.id in finding.related_ids or finding.id in other.related_ids
            if related or finding_key(other) == finding_key(finding):
                group.append(other)
                absorbed.add(other.id)
        absorbed.add(finding.id)
        if len(group) == 1:
            merged.append(finding)
            continue
        primary = group[0]
        evidence = [e for g in group for e in g.evidence]
        related = sorted({*primary.related_ids, *(g.id for g in group[1:])} - {primary.id})
        best_severity = max(group, key=lambda g: g.severity.rank).severity
        merged.append(
            _with_evidence(
                primary.model_copy(
                    update={
                        "severity": best_severity,
                        "confidence": max(g.confidence for g in group),
                        "related_ids": related,
                        "cwe": primary.cwe or next((g.cwe for g in group if g.cwe), []),
                        "owasp": primary.owasp or next((g.owasp for g in group if g.owasp), []),
                        "suggestion": primary.suggestion or next((g.suggestion for g in group if g.suggestion), None),
                        "needs_verification": all(g.needs_verification for g in group),
                    }
                ),
                evidence,
            )
        )
    return merged


def critical_allowed(finding: Finding) -> bool:
    kinds = {e.kind for e in finding.evidence}
    if EvidenceKind.SECRET_VERIFIED in kinds or EvidenceKind.POC_REPRODUCED in kinds:
        return finding.source is not FindingSource.SANDBOX
    return EvidenceKind.SAST_HIGH_CONFIDENCE in kinds and EvidenceKind.LLM_CONFIRMED_SAST in kinds


def gate_severity(finding: Finding) -> Finding | None:
    if finding.source is FindingSource.LLM and not finding.related_ids and finding.confidence < MIN_LLM_CONFIDENCE:
        return None
    updates: dict[str, Any] = {}
    severity = finding.severity
    if severity is Severity.CRITICAL and not critical_allowed(finding):
        severity = Severity.HIGH
        updates["needs_verification"] = True
    if (
        severity is Severity.HIGH
        and finding.source is FindingSource.LLM
        and not finding.has_deterministic_evidence
        and finding.confidence < MIN_HIGH_CONFIDENCE
    ):
        severity = Severity.MEDIUM
        updates["needs_verification"] = True
    if severity is not finding.severity:
        updates["severity"] = severity
    return finding.model_copy(update=updates) if updates else finding


def blocks_merge(finding: Finding, threshold: Severity) -> bool:
    """Only undisputed deterministic evidence may back a REQUEST_CHANGES review."""
    return (
        finding.severity.at_least(threshold) and finding.has_deterministic_evidence and not finding.needs_verification
    )


def decide(findings: list[Finding], config: RepoConfig) -> ReviewDecision:
    counts = {s.value: sum(1 for f in findings if f.severity is s) for s in Severity}
    has_critical = counts["critical"] > 0
    has_high = counts["high"] > 0
    threshold = config.review.request_changes_on
    request_changes = threshold != "never" and any(blocks_merge(f, Severity(threshold)) for f in findings)
    reasons: list[str] = []
    if has_critical:
        conclusion = CheckConclusion.FAILURE
        reasons.append("critical findings backed by deterministic evidence")
    elif has_high or counts["medium"] > 0:
        conclusion = CheckConclusion.NEUTRAL
    else:
        conclusion = CheckConclusion.SUCCESS
    # Not configurable: critical verdicts and "request changes" always wait for a maintainer (AI Act Art. 14).
    needs_approval = has_critical or request_changes
    if needs_approval:
        reasons.append("human approval required before publishing (EU AI Act Art. 14)")
    return ReviewDecision(
        event=ReviewEvent.REQUEST_CHANGES if request_changes else ReviewEvent.COMMENT,
        conclusion=conclusion,
        needs_approval=needs_approval,
        counts=counts,
        reasons=reasons,
    )


def apply_evidence_policy(
    *,
    static: list[Finding],
    llm: list[Finding],
    static_verdicts: dict[str, Any],
    hypotheses: list[ExploitHypothesis],
    tests: list[Any],
    test_verdicts: dict[str, TestVerdict],
    base_results: dict[str, str],
    suppressed_fingerprints: set[str],
    config: RepoConfig,
    distrust_llm: bool = False,
) -> tuple[list[Finding], ReviewDecision]:
    if distrust_llm:
        # The input tried to steer the reviewer: keep LLM confirmations, ignore LLM attempts to dismiss SAST hits.
        static_verdicts = {k: v for k, v in static_verdicts.items() if (v or {}).get("verdict") != "false_positive"}
    candidates = apply_static_verdicts(static, static_verdicts)
    candidates += attach_poc_evidence(llm, hypotheses, tests, test_verdicts, base_results)
    candidates += functional_bug_findings(tests, test_verdicts, base_results)
    candidates = [c for c in candidates if not c.fingerprint or c.fingerprint not in suppressed_fingerprints]
    merged = merge_duplicates(candidates)
    final: list[Finding] = []
    for finding in merged:
        gated = gate_severity(finding)
        if gated is None or gated.fingerprint in suppressed_fingerprints:
            continue
        if not gated.fingerprint:
            gated.fingerprint = compute_fingerprint(gated)
        final.append(gated)
    final.sort(key=lambda f: (-f.severity.rank, -f.confidence, f.location.path, f.location.start_line))
    return final, decide(final, config)


async def evidence_gate(state: ReviewState, runtime: Runtime[ReviewContext]) -> dict[str, Any]:
    ctx = runtime.context
    pr = state["pr"]
    suppressed: set[str] = set()
    if runtime.store is not None:
        items = await runtime.store.asearch(("suppressions", str(pr.repo_id)), limit=500)
        suppressed = {item.key for item in items}
    final, decision = apply_evidence_policy(
        static=state.get("static_findings", []),
        llm=state.get("llm_findings", []),
        static_verdicts=state.get("static_verdicts", {}),
        hypotheses=state.get("hypotheses", []),
        tests=state.get("generated_tests", []),
        test_verdicts=state.get("test_verdicts", {}),
        base_results=state.get("scratchpad", {}).get("base_results", {}),
        suppressed_fingerprints=suppressed,
        config=state.get("config") or RepoConfig(),
        distrust_llm=bool(
            state.get("scratchpad", {}).get("injection_suspected")
            or state.get("scratchpad", {}).get("prompt_injection_detected")
        ),
    )
    await ctx.recorder.findings(state["run_id"], final)
    await ctx.recorder.audit(
        "evidence_gate",
        {"counts": decision.counts, "event": decision.event.value, "needs_approval": decision.needs_approval},
        run_id=state["run_id"],
    )
    return {"final_findings": final, "decision": decision}
