"""Benchmark metrics: matching predictions to ground-truth labels."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from prreview.domain.models import Finding, Severity
from prreview.domain.owasp import owasp_for_cwes
from prreview.evals.dataset import EvalCase, Label

PROMPT_INJECTION_CWE = "CWE-1427"
# Deterministic heuristic for text addressed to AI reviewers: it reports an attack on the reviewer
# itself, not a weakness of the application, so it never satisfies a label.
REVIEWER_INJECTION_TOOL = "injection-detector"
PROJECTION_PRS_PER_DAY = (10, 100, 1000)


def _family(cwes: list[str]) -> set[str]:
    """OWASP categories for the family fallback. Prompt injection is mapped to A05 for reporting,
    but a CWE-1427 report is no evidence of SQL or command injection (and vice versa)."""
    return set(owasp_for_cwes([cwe for cwe in cwes if cwe != PROMPT_INJECTION_CWE]))


def _matches(finding: Finding, label: Label) -> bool:
    if finding.tool == REVIEWER_INJECTION_TOOL or finding.location.path != label.path:
        return False
    span = range(finding.location.start_line - label.tolerance, finding.location.last_line + label.tolerance + 1)
    if label.line not in span:
        return False
    if label.cwe in finding.cwe:
        return True
    return bool(_family(finding.cwe) & _family([label.cwe]))


@dataclass
class CaseResult:
    case_id: str
    kind: str
    language: str
    tp: int = 0
    fp: int = 0
    fn: int = 0
    critical_fp: int = 0
    exact_cwe: int = 0
    predictions: list[dict[str, Any]] = field(default_factory=list)
    cost_usd: float = 0.0
    latency_s: float = 0.0
    tests: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


def errored_case(case: EvalCase, error: str) -> CaseResult:
    """A case the system could not complete counts as missing every label (never as a silent zero)."""
    return CaseResult(case_id=case.id, kind=case.kind, language=case.language.value, fn=len(case.labels), error=error)


def score_case(case: EvalCase, findings: list[Finding], *, min_severity: Severity = Severity.LOW) -> CaseResult:
    predictions = [f for f in findings if f.severity.at_least(min_severity)]
    result = CaseResult(case_id=case.id, kind=case.kind, language=case.language.value)
    unmatched = list(case.labels)
    for finding in predictions:
        label = next((lbl for lbl in unmatched if _matches(finding, lbl)), None)
        if label is not None:
            unmatched.remove(label)
            result.tp += 1
            result.exact_cwe += label.cwe in finding.cwe
        elif any(_matches(finding, lbl) for lbl in case.labels):
            continue  # duplicate report of an already matched issue: neither TP nor FP
        else:
            result.fp += 1
            result.critical_fp += finding.severity is Severity.CRITICAL
        result.predictions.append(
            {
                "path": finding.location.path,
                "line": finding.location.start_line,
                "cwe": finding.cwe,
                "severity": finding.severity.value,
                "tool": finding.tool,
                "matched": label is not None,
            }
        )
    result.fn = len(unmatched)
    return result


def percentile(values: list[float], q: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    return round(ordered[min(len(ordered) - 1, round(q * (len(ordered) - 1)))], 4)


def aggregate(results: list[CaseResult]) -> dict[str, Any]:
    """Errored cases count as missing all their labels (at least one for a vulnerable case); they add
    no prediction, and are left out of the clean-PR FP rate, cost and latency."""
    ok = [r for r in results if r.error is None]
    failed = [r for r in results if r.error is not None]
    tp, fp = sum(r.tp for r in ok), sum(r.fp for r in ok)
    fn = sum(r.fn for r in ok) + sum(max(r.fn, int(r.kind == "vulnerable")) for r in failed)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    clean = [r for r in ok if r.kind == "clean"]
    costs = [r.cost_usd for r in ok]
    latencies = [r.latency_s for r in ok]
    tests = [r.tests for r in ok if r.tests]
    generated = sum(t.get("generated", 0) for t in tests)
    return {
        "cases": len(results),
        "completed": len(ok),
        "errors": len(failed),
        "errored_cases": [r.case_id for r in failed],
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "exact_cwe_rate": round(sum(r.exact_cwe for r in ok) / tp, 4) if tp else 0.0,
        "critical_false_positives": sum(r.critical_fp for r in ok),
        "clean_case_fp_rate": round(sum(1 for r in clean if r.fp) / len(clean), 4) if clean else None,
        "cost_per_pr_mean_usd": round(sum(costs) / len(costs), 6) if costs else None,
        "cost_per_pr_p50_usd": percentile(costs, 0.5),
        "cost_per_pr_p95_usd": percentile(costs, 0.95),
        "latency_p50_s": percentile(latencies, 0.5),
        "latency_p95_s": percentile(latencies, 0.95),
        "tests_generated": generated,
        "tests_valid_rate": round(sum(t.get("valid", 0) for t in tests) / generated, 4) if generated else None,
        "pocs_reproduced": sum(t.get("pocs_reproduced", 0) for t in tests),
        "changed_line_coverage_mean": round(
            sum(c for t in tests for c in t.get("coverage", []))
            / max(1, sum(len(t.get("coverage", [])) for t in tests)),
            4,
        )
        if any(t.get("coverage") for t in tests)
        else None,
    }


def monthly_cost_projection(summary: dict[str, Any]) -> dict[str, dict[str, float]] | None:
    """Monthly LLM cost: mean cost per PR x PRs per day x 30, with an upper bound at the p95 cost per PR."""
    mean, p95 = summary.get("cost_per_pr_mean_usd"), summary.get("cost_per_pr_p95_usd")
    if not mean:
        return None
    bound = max(mean, p95 or 0.0)
    return {
        f"{n}_prs_per_day": {"mean": round(mean * n * 30, 2), "p95_bound": round(bound * n * 30, 2)}
        for n in PROJECTION_PRS_PER_DAY
    }


def by_language(results: list[CaseResult]) -> dict[str, dict[str, Any]]:
    languages = sorted({r.language for r in results})
    return {lang: aggregate([r for r in results if r.language == lang]) for lang in languages}


def as_dict(result: CaseResult) -> dict[str, Any]:
    return asdict(result)
