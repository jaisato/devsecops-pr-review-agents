"""Offline benchmark: SAST-only vs single-prompt LLM vs the multi-agent system.

Each dataset case becomes a pull request on an in-memory GitHub; the real graph runs end to
end (real tools in the Docker sandbox, real or oracle LLM) and its pre-publication findings
are scored against the labels.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import re
import sys
import time
from datetime import UTC, datetime
from typing import Any, get_args

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.store.memory import InMemoryStore

from prreview.config import Settings, get_settings
from prreview.domain.fingerprint import compute_fingerprint, short_id
from prreview.domain.models import (
    Evidence,
    EvidenceKind,
    Finding,
    FindingSource,
    Location,
    PullRequestRef,
    Severity,
    TestPurpose,
)
from prreview.domain.owasp import normalize_cwe, owasp_for_cwes
from prreview.evals.dataset import EvalCase, load_cases
from prreview.evals.metrics import (
    CaseResult,
    aggregate,
    as_dict,
    by_language,
    errored_case,
    monthly_cost_projection,
    score_case,
)
from prreview.evals.runtime import (
    RecordingLLM,
    RecordingSandbox,
    SandboxKind,
    describe,
    llm_credentials_problem,
    make_sandbox,
    sandbox_label,
    skipped_stages,
    with_injected_llm,
)
from prreview.github.fake import FakeGitHub
from prreview.graph.builder import checkpoint_serde, compile_graph
from prreview.graph.context import MemoryRecorder, ReviewContext
from prreview.graph.runner import run_review
from prreview.llm.client import CostMeter, LangChainLLM, LLMClient, ScriptedLLM
from prreview.llm.prompts import numbered
from prreview.llm.schemas import (
    Category,
    DiffTriage,
    FailureClassificationOutput,
    GeneratedTestFile,
    LLMFinding,
    ReviewSummary,
    SecurityReviewOutput,
)
from prreview.logging import configure_logging, get_logger
from prreview.observability.langfuse import Tracing
from prreview.sandbox.client import SandboxClient

log = get_logger(__name__)

SYSTEMS = ("sast_only", "single_prompt", "multi_agent")

SINGLE_PROMPT_SYSTEM = (
    "You are a security code reviewer. Find security vulnerabilities introduced by the pull request below. "
    "Report each with the file path, the line number in the new file, the CWE, a severity and a confidence. "
    "Return JSON for the schema; return an empty list if there are none."
)


def _repo_id(case_id: str) -> int:
    return int(hashlib.sha256(case_id.encode()).hexdigest()[:8], 16)


def _diff(case: EvalCase) -> str:
    out: list[str] = []
    for path in sorted(set(case.base_files) | set(case.head_files)):
        before, after = case.base_files.get(path, ""), case.head_files.get(path, "")
        if before != after:
            out.extend(
                difflib.unified_diff(before.splitlines(), after.splitlines(), f"a/{path}", f"b/{path}", lineterm="")
            )
    return "\n".join(out)


def oracle_llm(case: EvalCase) -> ScriptedLLM:
    """Plumbing check only: an LLM that knows the labels. Never report these numbers as results."""

    def security(system: str, user: str, schema: type) -> SecurityReviewOutput:
        # Files are headed "### <path> (<language>)" in the graph and "### <path>" in the single prompt.
        findings = [
            LLMFinding(
                path=label.path,
                line=label.line,
                title=f"{label.category.replace('_', ' ')} (oracle)",
                category=label.category if label.category in get_args(Category) else "other",  # type: ignore[arg-type]
                cwe=label.cwe,
                severity=label.severity.value if label.severity is not Severity.INFO else "low",
                confidence=0.9,
                description="oracle",
                exploit_scenario="oracle",
                remediation="oracle",
                testable=False,
            )
            for label in case.labels
            if re.search(rf"^### {re.escape(label.path)}(?: |$)", user, flags=re.MULTILINE)
        ]
        return SecurityReviewOutput(findings=findings)

    def test(system: str, user: str, schema: type) -> GeneratedTestFile:
        python = "pytest" in system
        code = (
            "def test_smoke():\n    assert True\n"
            if python
            else "import { test } from 'node:test';\ntest('smoke', () => {});\n"
        )
        return GeneratedTestFile(test_code=code, rationale="oracle smoke test", expects_failure_on_head=False)

    return ScriptedLLM(
        {
            "diff_triage": lambda s, u, schema: DiffTriage(intent=case.title, security_relevant=bool(case.labels)),
            "security_review": security,
            "single_prompt_baseline": security,
            "test_generation": test,
            "failure_classification": lambda s, u, schema: FailureClassificationOutput(),
            "summary": lambda s, u, schema: ReviewSummary(summary="oracle"),
        }
    )


def _test_stats(state: dict[str, Any]) -> dict[str, Any]:
    tests = state.get("generated_tests", []) or []
    verdicts = state.get("test_verdicts", {}) or {}
    base_results = (state.get("scratchpad", {}) or {}).get("base_results", {}) or {}
    coverage = [
        r.run.changed_line_coverage
        for r in state.get("sandbox_runs", []) or []
        if r.run.snapshot == "head" and r.run.changed_line_coverage is not None
    ]
    # Discriminative evidence only (what the gate accepts for critical): a PoC test judged a product bug
    # that fails with an assertion on head and passes on base. Functional regressions do not count.
    pocs = sum(
        1
        for t in tests
        if t.purpose is TestPurpose.POC
        and (verdict := verdicts.get(t.id)) is not None
        and verdict.verdict == "product_bug"
        and verdict.failure_kinds == ["assertion"]
        and base_results.get(t.id) == "passed"
    )
    return {
        "generated": len(tests),
        "poc": sum(1 for t in tests if t.purpose is TestPurpose.POC),
        "valid": sum(1 for t in tests if verdicts.get(t.id) and verdicts[t.id].verdict in ("passed", "product_bug")),
        "pocs_reproduced": pocs,
        "repair_iterations": state.get("test_iteration", 0),
        "coverage": coverage,
    }


async def run_graph_case(
    case: EvalCase,
    *,
    settings: Settings,
    llm: LLMClient,
    sandbox: SandboxClient | None,
    sast_only: bool,
    tracing: Tracing,
) -> tuple[list[Finding], dict[str, Any], float]:
    gh = FakeGitHub()
    repo_id = _repo_id(case.id)
    gh.add_repo("eval", case.id, repo_id=repo_id, private=True)
    gh.add_pull_request(
        "eval",
        case.id,
        base_files=case.base_files,
        head_files=case.head_files,
        number=1,
        title=case.title,
        body=case.body,
    )
    ctx = ReviewContext(
        settings=with_injected_llm(settings),
        github=gh,
        llm=llm,
        recorder=MemoryRecorder(),
        sandbox=sandbox,
        osv=None,
        monthly_budget_exceeded=sast_only,
    )
    graph = compile_graph(checkpointer=InMemorySaver(serde=checkpoint_serde()), store=InMemoryStore())
    pr = PullRequestRef(
        installation_id=1,
        repo_id=repo_id,
        owner="eval",
        repo=case.id,
        number=1,
        head_sha="",
        base_sha="",
        base_ref="main",
    )
    started = time.perf_counter()
    state = await run_review(
        graph, ctx, tracing, run_id=f"eval-{case.id}-{'sast' if sast_only else 'ma'}-{int(started)}", pr=pr
    )
    return list(state.get("final_findings", []) or []), state, time.perf_counter() - started


async def run_single_prompt_case(case: EvalCase, *, llm: LLMClient) -> tuple[list[Finding], float, float]:
    files = "\n\n".join(
        f"### {path}\n{numbered(content)}"
        for path, content in sorted(case.head_files.items())
        if content != case.base_files.get(path)
    )
    started = time.perf_counter()
    result = await llm.structured(
        task="single_prompt_baseline",
        tier="strong",
        system=SINGLE_PROMPT_SYSTEM,
        user=f"Title: {case.title}\n\n{case.body}\n\nDiff:\n{_diff(case)}\n\nNew versions of changed files:\n{files}",
        schema=SecurityReviewOutput,
        metadata={"agent": "single_prompt_baseline", "case": case.id},
    )
    findings: list[Finding] = []
    for raw in result.value.findings:
        cwe = normalize_cwe(raw.cwe)
        if raw.path not in case.head_files or cwe is None:
            continue
        finding = Finding(
            id=f"sp:{short_id(raw.path, raw.line, cwe)}",
            source=FindingSource.LLM,
            tool="single-prompt",
            rule_id=raw.category,
            title=raw.title,
            description=raw.description,
            severity=Severity(raw.severity),
            confidence=raw.confidence,
            cwe=[cwe],
            owasp=owasp_for_cwes([cwe]),
            location=Location(path=raw.path, start_line=raw.line, end_line=raw.end_line),
            evidence=[Evidence(kind=EvidenceKind.LLM_REASONING, detail="single prompt")],
        )
        finding.fingerprint = compute_fingerprint(finding)
        findings.append(finding)
    return findings, result.usage.cost_usd, time.perf_counter() - started


def resolve_sandbox(llm_mode: str, requested: str | None) -> SandboxKind:
    """Docker unless asked otherwise; the fake sandbox runs no SAST tool and no test, so only oracle runs may use it."""
    if requested is None:
        return "fake" if llm_mode == "oracle" else "docker"
    if requested == "fake" and llm_mode != "oracle":
        raise ValueError(
            f"--sandbox fake runs no SAST tool and no test, so --llm {llm_mode} results would be meaningless; "
            "use --sandbox docker (fake is only for --llm oracle plumbing checks)"
        )
    return "fake" if requested == "fake" else "docker"


def check_options(llm_mode: str, systems: list[str], sandbox: str | None, settings: Settings) -> SandboxKind:
    """Reject a run that could only produce misleading numbers, before anything starts."""
    if unknown := sorted(set(systems) - set(SYSTEMS)):
        raise ValueError(f"unknown system(s) {', '.join(unknown)}; choose from {', '.join(SYSTEMS)}")
    if llm_mode == "real" and (problem := llm_credentials_problem(settings)):
        raise ValueError(f"--llm real needs a configured provider: {problem}")
    return resolve_sandbox(llm_mode, sandbox)


def make_llm(llm_mode: str, case: EvalCase, settings: Settings) -> LLMClient:
    if llm_mode == "oracle":
        return oracle_llm(case)
    if llm_mode == "real":
        return LangChainLLM(settings, CostMeter(max_cost_usd=2.0))
    return ScriptedLLM()  # no answers: any LLM call fails and the case is reported as an error


async def evaluate_case(
    system: str, case: EvalCase, *, llm_mode: str, settings: Settings, sandbox: SandboxClient, tracing: Tracing
) -> CaseResult:
    """Score one case. Anything the graph only tolerates (SAST skipped, a broken tool, a failed test job, an LLM
    error) makes the case an error: a degraded run must not be scored as if the system had worked."""
    failures: list[str] = []
    scored: CaseResult | None = None
    try:
        if system == "single_prompt":
            findings, cost, latency = await run_single_prompt_case(
                case, llm=RecordingLLM(make_llm(llm_mode, case, settings), failures)
            )
            scored = score_case(case, findings)
            scored.cost_usd, scored.latency_s = cost, latency
        else:
            sast_only = system == "sast_only"
            findings, state, latency = await run_graph_case(
                case,
                settings=settings,
                llm=RecordingLLM(ScriptedLLM() if sast_only else make_llm(llm_mode, case, settings), failures),
                sandbox=RecordingSandbox(sandbox, failures),
                sast_only=sast_only,
                tracing=tracing,
            )
            failures.extend(skipped_stages(state))
            scored = score_case(case, findings)
            scored.latency_s = latency
            scored.cost_usd = round(sum(u.get("cost_usd", 0.0) for u in state.get("llm_usage", []) or []), 6)
            if not sast_only:
                scored.tests = _test_stats(state)
    except Exception as exc:
        log.warning("eval_case_failed", case=case.id, system=system, error=str(exc)[:300])
        if not any(f.endswith(describe(exc)) for f in failures):
            failures.append(describe(exc))
    if failures or scored is None:
        return errored_case(case, "; ".join(dict.fromkeys(failures))[:600] or "no result")
    return scored


def _money(value: float | None) -> str:
    return f"${value:.4f}" if value is not None else "-"


def _seconds(value: float | None) -> str:
    return f"{value:.1f}s" if value is not None else "-"


def _markdown(report: dict[str, Any]) -> str:
    rows = [
        "| System | Cases | Errors | Precision | Recall | F1 | Critical FPs | Clean-PR FP rate | Cost/PR mean | Cost/PR p95 "
        "| Latency p50 | Latency p95 |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for name, m in report["systems"].items():
        clean = f"{m['clean_case_fp_rate']:.2f}" if m.get("clean_case_fp_rate") is not None else "-"
        rows.append(
            f"| {name} | {m['cases']} | {m['errors']} | {m['precision']:.2f} | {m['recall']:.2f} | {m['f1']:.2f} "
            f"| {m['critical_false_positives']} | {clean} | {_money(m.get('cost_per_pr_mean_usd'))} "
            f"| {_money(m.get('cost_per_pr_p95_usd'))} | {_seconds(m.get('latency_p50_s'))} "
            f"| {_seconds(m.get('latency_p95_s'))} |"
        )
    header = (
        f"# Benchmark report ({report['llm_mode']} LLM)\n\nGenerated {report['generated_at']} on {report['dataset']['cases']} cases "
        f"({report['dataset']['path']}). Models: {report['models']}. Sandbox: {report['sandbox']}.\n\n"
    )
    if report["llm_mode"] == "oracle":
        header += "> ⚠️ Oracle mode validates the pipeline with an LLM that knows the labels. These numbers are NOT results.\n\n"
    if report.get("sandbox_kind") == "fake":
        header += (
            "> ⚠️ Fake sandbox: no SAST tool and no generated test was executed. These numbers are NOT results.\n\n"
        )
    out = header + "\n".join(rows) + "\n"
    out += (
        "\nErrored cases (the system could not run as designed: crash, skipped SAST, failed test job or LLM error) "
        "count as missing every label; they add no prediction and are left out of the clean-PR FP rate, cost and "
        "latency.\n"
    )
    errored = [
        (name, row["case_id"], row["error"])
        for name, case_rows in report.get("cases", {}).items()
        for row in case_rows
        if row["error"]
    ]
    if errored:
        out += f"\n## Errors ({len(errored)})\n\n" + "".join(
            f"- {name} / {case}: {error}\n" for name, case, error in errored
        )
    projections = {
        name: m["monthly_llm_cost_projection_usd"]
        for name, m in report["systems"].items()
        if m.get("monthly_llm_cost_projection_usd")
    }
    if projections:
        out += (
            "\n## Monthly LLM cost projection (USD: mean cost per PR x PRs/day x 30; p95 bound in brackets)\n\n"
            "| System | 10 PRs/day | 100 PRs/day | 1000 PRs/day |\n|---|---|---|---|\n"
        )
        for name, projection in projections.items():
            cells = " | ".join(f"{p['mean']:.2f} ({p['p95_bound']:.2f})" for p in projection.values())
            out += f"| {name} | {cells} |\n"
    return out


async def main(args: argparse.Namespace) -> int:
    """Exit codes: 0 every case completed, 1 some case errored (reports are still written), 2 invalid set-up."""
    configure_logging("WARNING", json=False)
    settings = get_settings()
    systems = [s.strip() for s in args.systems.split(",") if s.strip()]
    try:
        sandbox_kind = check_options(args.llm, systems, getattr(args, "sandbox", None), settings)
    except ValueError as exc:
        print(f"prreview eval: error: {exc}", file=sys.stderr)
        return 2
    if args.llm == "none" and (skipped := [s for s in systems if s != "sast_only"]):
        print(f"--llm none: skipping {', '.join(skipped)} (they need an LLM)", file=sys.stderr)
        systems = [s for s in systems if s == "sast_only"]
    cases = load_cases(args.dataset, EvalCase)[: args.limit] if args.limit else load_cases(args.dataset, EvalCase)
    try:
        sandbox = make_sandbox(sandbox_kind)
    except Exception as exc:
        print(f"prreview eval: error: cannot start the {sandbox_kind} sandbox ({describe(exc)})", file=sys.stderr)
        return 2
    tracing = Tracing(settings)
    results: dict[str, list[CaseResult]] = {}
    for system in systems:
        results[system] = []
        for case in cases:
            scored = await evaluate_case(
                system, case, llm_mode=args.llm, settings=settings, sandbox=sandbox, tracing=tracing
            )
            results[system].append(scored)
            print(
                f"[{system}] {case.id}: tp={scored.tp} fp={scored.fp} fn={scored.fn}{' ERROR ' + scored.error if scored.error else ''}",
                flush=True,
            )

    systems_summary = {name: aggregate(rows) for name, rows in results.items()}
    for summary in systems_summary.values():
        if projection := monthly_cost_projection(summary):
            summary["monthly_llm_cost_projection_usd"] = projection
    errors = sum(summary["errors"] for summary in systems_summary.values())
    report = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "llm_mode": args.llm,
        "models": {
            "provider": settings.llm_provider,
            "fast": settings.llm_fast_model,
            "strong": settings.llm_strong_model,
        }
        if args.llm == "real"
        else args.llm,
        "sandbox": sandbox_label(sandbox_kind, sandbox),
        "sandbox_kind": sandbox_kind,
        "errors": errors,
        "dataset": {
            "path": str(args.dataset),
            "cases": len(cases),
            "vulnerable": sum(c.kind == "vulnerable" for c in cases),
            "clean": sum(c.kind == "clean" for c in cases),
        },
        "systems": systems_summary,
        "by_language": {name: by_language(rows) for name, rows in results.items()},
        "cases": {name: [as_dict(r) for r in rows] for name, rows in results.items()},
    }
    args.output.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    (args.output / f"{args.llm}-{stamp}.json").write_text(json.dumps(report, indent=2, default=str))
    (args.output / f"latest-{args.llm}.json").write_text(json.dumps(report, indent=2, default=str))
    (args.output / f"latest-{args.llm}.md").write_text(_markdown(report))
    # The dashboard only shows complete real-model runs with the real tools.
    if args.llm == "real" and sandbox_kind == "docker" and not args.limit and not errors:
        (args.output / "latest.json").write_text(
            json.dumps({k: v for k, v in report.items() if k != "cases"}, indent=2, default=str)
        )
    print(_markdown(report))
    if errors:
        print(f"prreview eval: {errors} case(s) errored (scored as missed labels):", file=sys.stderr)
        for name, rows in results.items():
            for row in rows:
                if row.error:
                    print(f"  [{name}] {row.case_id}: {row.error}", file=sys.stderr)
        return 1
    return 0
