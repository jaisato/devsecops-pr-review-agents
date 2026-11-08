"""Sandbox agent: executes generated tests in the isolated runner and judges failures."""

from __future__ import annotations

import asyncio
import secrets
import time
from collections import defaultdict
from collections.abc import Awaitable, Callable
from pathlib import PurePosixPath
from typing import Any

from langgraph.runtime import Runtime

from prreview.domain.models import ChangeKind, GeneratedTest, Language, SandboxRun, TestOutcome, TestPurpose
from prreview.github.gateway import GitHubError
from prreview.graph.context import ReviewContext
from prreview.graph.nodes._common import usage_entry
from prreview.graph.nodes.test_generator import frameworks, syntax_error
from prreview.graph.state import ReviewState, SandboxRunRecord, TestVerdict
from prreview.guardrails.spotlight import new_nonce, preamble, wrap_untrusted
from prreview.languages.base import RepoSnapshotInfo
from prreview.languages.python import module_for_path
from prreview.llm.client import LLMError
from prreview.llm.prompts import render
from prreview.llm.schemas import FailureClassificationOutput
from prreview.logging import get_logger
from prreview.sandbox.client import SandboxError, SandboxTimeoutError
from prreview.sandbox.protocol import TestRunSpec

log = get_logger(__name__)

DETERMINISTIC_TEST_BUGS = {"import", "syntax", "fixture"}
PRODUCT_BUG_MIN_CONFIDENCE = 0.7
# Tarball downloads and sandbox runs of one execution of this node share this budget, so the node ends
# before its LangGraph timeout (graph/builder.py) even when the runner is slow, busy or unreachable; the
# remainder of that timeout is left for the failure-classification LLM call.
SANDBOX_BUDGET_S = 1800


async def within[T](deadline: float, call: Callable[[], Awaitable[T]]) -> T:
    """Run a sandbox step before ``deadline`` (monotonic clock) or raise SandboxTimeoutError."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise SandboxTimeoutError("sandbox time budget of this review step exhausted")
    try:
        async with asyncio.timeout(remaining):
            return await call()
    except TimeoutError as exc:
        raise SandboxTimeoutError("sandbox time budget of this review step exhausted") from exc


def _failure_text(cases: list[Any], run: SandboxRun) -> str:
    parts = [
        f"{c.test_id}: {c.outcome.value} [{c.failure_kind}] {c.message}\n{c.traceback}"
        for c in cases
        if c.outcome in (TestOutcome.FAILED, TestOutcome.ERROR)
    ]
    if not parts:
        parts = [run.error or "", run.log_tail]
    return "\n\n".join(p for p in parts if p)[:4000]


def control_test(tests: list[GeneratedTest], framework: str) -> tuple[str, str]:
    """A trivially passing test with an unpredictable name.

    If it does not pass, the environment (e.g. a conftest.py or test setup file added by the
    pull request) is interfering with test execution and no result of that run is trusted.
    """
    nonce = secrets.token_hex(4)
    first = tests[0]
    if first.language is Language.PYTHON:
        return f"tests/ai_generated/test_ai_control_{nonce}.py", f"def test_control_{nonce}():\n    assert 1 + 1 == 2\n"
    directory = str(PurePosixPath(first.path).parent)
    suffix = PurePosixPath(first.path).suffix or ".js"
    path = f"{directory}/control_{nonce}.ai.test{suffix}"
    if framework == "vitest":
        body = f"import {{ it, expect }} from 'vitest';\nit('control {nonce}', () => {{ expect(1 + 1).toBe(2); }});\n"
    elif framework == "jest":
        body = f"it('control {nonce}', () => {{ expect(1 + 1).toBe(2); }});\n"
    else:
        body = f"import('node:test').then(({{ test }}) => test('control {nonce}', () => {{}}));\n"
    return path, body


def control_passed(run: SandboxRun, path: str) -> bool:
    cases = run.case_for(path)
    return bool(cases) and all(c.outcome is TestOutcome.PASSED for c in cases)


def _spec(
    tests: list[GeneratedTest], ecosystem: str, state: ReviewState, snapshot: str, extra: dict[str, str] | None = None
) -> TestRunSpec:
    fw = frameworks(state)[ecosystem]
    # Coverage is computed over the changed source files of this ecosystem only (not configs, docs or other languages).
    changed = {
        f.path: f.added_lines
        for f in state.get("changed_files", [])
        if f.reviewable and f.added_lines and f.language is not None and f.language.ecosystem == ecosystem
    }
    info = RepoSnapshotInfo(paths=state.get("repo_paths", []))
    roots = sorted({module_for_path(p, info)[1] for p in changed if p.endswith(".py")} | {""})
    return TestRunSpec(
        snapshot=snapshot,  # type: ignore[arg-type]
        ecosystem=ecosystem,  # type: ignore[arg-type]
        framework=fw.name,  # type: ignore[arg-type]
        package_manager=fw.package_manager,
        typescript=fw.typescript,
        test_files={**{t.path: t.content for t in tests}, **(extra or {})},
        changed_lines=changed if snapshot == "head" else {},
        python_paths=roots,
    )


def judge_deterministically(test: GeneratedTest, run: SandboxRun) -> TestVerdict | None:
    """Return a verdict when no LLM judgement is needed, else None."""
    if not run.install_ok:
        return TestVerdict(
            test_id=test.id,
            test_path=test.path,
            verdict="environment",
            explanation="dependency installation failed",
            failure=_failure_text([], run),
        )
    if run.timed_out or run.error:
        reason = "sandbox timeout" if run.timed_out else run.error or "sandbox error"
        return TestVerdict(
            test_id=test.id,
            test_path=test.path,
            verdict="environment",
            explanation=reason,
            failure=_failure_text([], run),
        )
    cases = run.case_for(test.path)
    if not cases:
        return TestVerdict(
            test_id=test.id,
            test_path=test.path,
            verdict="test_bug",
            explanation="no test was collected",
            failure=_failure_text([], run),
        )
    failing = [c for c in cases if c.outcome in (TestOutcome.FAILED, TestOutcome.ERROR)]
    if not failing and all(c.outcome is TestOutcome.SKIPPED for c in cases):
        return TestVerdict(
            test_id=test.id, test_path=test.path, verdict="inconclusive", explanation="every test was skipped"
        )
    if not failing:
        return TestVerdict(test_id=test.id, test_path=test.path, verdict="passed")
    if any(c.failure_kind in DETERMINISTIC_TEST_BUGS for c in failing):
        return TestVerdict(
            test_id=test.id,
            test_path=test.path,
            verdict="test_bug",
            explanation="import/syntax/fixture error in the generated test",
            failure=_failure_text(failing, run),
        )
    if any(c.failure_kind == "timeout" for c in failing):
        return TestVerdict(
            test_id=test.id,
            test_path=test.path,
            verdict="environment",
            explanation="test timeout",
            failure=_failure_text(failing, run),
        )
    return None


async def _classify(
    ctx: ReviewContext, state: ReviewState, pending: list[tuple[GeneratedTest, str, list[str]]]
) -> tuple[dict[str, TestVerdict], list[dict[str, Any]], list[str]]:
    if not pending:
        return {}, [], []
    nonce = new_nonce()
    contents = state.get("head_contents", {})
    items = [
        {
            "test_id": test.id,
            "purpose": test.purpose.value,
            "target": test.target_symbol,
            "expects_failure": test.purpose is TestPurpose.POC,
            "test_code": wrap_untrusted("generated_test", test.content[:6000], nonce),
            "failure": wrap_untrusted("sandbox_output", failure, nonce),
            "source": wrap_untrusted("source", contents.get(test.target_symbol.split("::")[0], "")[:6000], nonce),
        }
        for test, failure, _kinds in pending
    ]
    try:
        result = await ctx.llm.structured(
            task="failure_classification",
            tier="fast",
            system=render("failure_classification", "system", preamble=preamble(nonce)),
            user=render("failure_classification", "user", items=items),
            schema=FailureClassificationOutput,
            metadata={"run_id": state["run_id"], "agent": "sandbox"},
        )
    except LLMError as exc:
        verdicts = {
            t.id: TestVerdict(
                test_id=t.id, test_path=t.path, verdict="inconclusive", explanation="classifier unavailable", failure=f
            )
            for t, f, _k in pending
        }
        return verdicts, [], [f"sandbox: failure classifier unavailable ({exc.__class__.__name__})"]
    by_id = {v.test_id: v for v in result.value.verdicts}
    verdicts: dict[str, TestVerdict] = {}
    for test, failure, kinds in pending:
        raw = by_id.get(test.id)
        if raw is None:
            verdicts[test.id] = TestVerdict(
                test_id=test.id, test_path=test.path, verdict="inconclusive", failure=failure
            )
            continue
        verdict = raw.verdict
        if verdict == "product_bug" and raw.confidence < PRODUCT_BUG_MIN_CONFIDENCE:
            verdict = "inconclusive"
        verdicts[test.id] = TestVerdict(
            test_id=test.id,
            test_path=test.path,
            verdict=verdict,
            confidence=raw.confidence,
            explanation=raw.explanation,
            failure=failure,
            failure_kinds=kinds,
        )
    return verdicts, [usage_entry("failure_classification", result)], []


async def sandbox_executor(state: ReviewState, runtime: Runtime[ReviewContext]) -> dict[str, Any]:
    ctx = runtime.context
    pr = state["pr"]
    iteration = state.get("test_iteration", 1)
    tests = state.get("generated_tests", [])
    if ctx.sandbox is None or not tests:
        return {"needs_repair": False, "errors": [] if tests else ["sandbox: no tests to run"]}

    verdicts: dict[str, TestVerdict] = dict(state.get("test_verdicts", {}))
    runnable: list[GeneratedTest] = []
    for test in tests:
        if test.iteration != iteration - 1 and test.id in verdicts:
            continue  # unchanged since its last execution: keep the previous verdict
        problem = syntax_error(test.content, test.language, test.path)
        if problem:
            verdicts[test.id] = TestVerdict(
                test_id=test.id, test_path=test.path, verdict="test_bug", explanation="syntax error", failure=problem
            )
        else:
            runnable.append(test)

    by_ecosystem: dict[str, list[GeneratedTest]] = defaultdict(list)
    for test in runnable:
        by_ecosystem[test.language.ecosystem].append(test)

    records: list[SandboxRunRecord] = []
    errors: list[str] = []
    usage: list[dict[str, Any]] = []
    head_runs: dict[str, SandboxRun] = {}
    tampered: set[str] = set()
    sandbox = ctx.sandbox
    deadline = time.monotonic() + SANDBOX_BUDGET_S
    try:
        archive = (
            await within(deadline, lambda: ctx.github.download_tarball(pr.owner, pr.repo, pr.head_sha))
            if by_ecosystem
            else b""
        )
        for ecosystem, group in by_ecosystem.items():
            framework = frameworks(state)[ecosystem].name
            control_path, control_body = control_test(group, framework)
            spec = _spec(group, ecosystem, state, "head", extra={control_path: control_body})
            run = await within(
                deadline,
                lambda spec=spec: sandbox.run_tests(installation_id=pr.installation_id, archive=archive, spec=spec),
            )
            if run.install_ok and not run.timed_out and not run.error and not control_passed(run, control_path):
                tampered.add(ecosystem)
            head_runs[ecosystem] = run
            records.append(SandboxRunRecord(iteration=iteration, ecosystem=ecosystem, run=run))
    except (SandboxError, GitHubError, OSError) as exc:
        log.warning("sandbox_unavailable", error=str(exc))
        what = "repository archive" if isinstance(exc, GitHubError) else "runner"
        return {
            "needs_repair": False,
            "test_verdicts": verdicts,
            "errors": [f"sandbox: {what} unavailable ({exc.__class__.__name__}); tests not verified"],
        }

    pending: list[tuple[GeneratedTest, str, list[str]]] = []
    for test in runnable:
        run = head_runs[test.language.ecosystem]
        if test.language.ecosystem in tampered:
            verdicts[test.id] = TestVerdict(
                test_id=test.id,
                test_path=test.path,
                verdict="environment",
                explanation="the control test did not pass: the test environment is unreliable (it may be modified by the pull request)",
                failure=_failure_text([], run),
            )
            continue
        verdict = judge_deterministically(test, run)
        if verdict is not None:
            verdicts[test.id] = verdict
        else:
            failing = [c for c in run.case_for(test.path) if c.outcome in (TestOutcome.FAILED, TestOutcome.ERROR)]
            kinds = sorted({c.failure_kind for c in failing if c.failure_kind})
            pending.append((test, _failure_text(failing, run), kinds))
    classified, use, errs = await _classify(ctx, state, pending)
    verdicts.update(classified)
    usage += use
    errors += errs

    needs_repair = (
        not tampered
        and any(v.verdict == "test_bug" for v in verdicts.values())
        and iteration < ctx.settings.max_test_iterations
    )
    if tampered:
        errors.append(
            f"sandbox: control test failed for {', '.join(sorted(tampered))}; generated test results not trusted"
        )
    update: dict[str, Any] = {
        "sandbox_runs": records,
        "test_verdicts": verdicts,
        "needs_repair": needs_repair,
        "llm_usage": usage,
        "errors": errors,
    }
    if needs_repair:
        return update

    # Final iteration: run discriminative candidates on the BASE snapshot.
    symbols = {f"{s.path}::{s.qualified_name}": s for s in state.get("changed_symbols", [])}
    candidates = [
        t
        for t in tests
        if verdicts.get(t.id)
        and verdicts[t.id].verdict in ("product_bug", "passed", "inconclusive")
        and (s := symbols.get(t.target_symbol)) is not None
        and s.change is ChangeKind.MODIFIED
    ]
    base_results: dict[str, str] = {}
    if candidates:
        base_by_eco: dict[str, list[GeneratedTest]] = defaultdict(list)
        for t in candidates:
            base_by_eco[t.language.ecosystem].append(t)
        try:
            base_archive = await within(deadline, lambda: ctx.github.download_tarball(pr.owner, pr.repo, pr.base_sha))
            for ecosystem, group in base_by_eco.items():
                spec = _spec(group, ecosystem, state, "base")
                run = await within(
                    deadline,
                    lambda spec=spec: sandbox.run_tests(
                        installation_id=pr.installation_id, archive=base_archive, spec=spec
                    ),
                )
                records.append(SandboxRunRecord(iteration=iteration, ecosystem=ecosystem, run=run))
                for t in group:
                    cases = run.case_for(t.path)
                    if not run.install_ok or run.timed_out or run.error or not cases:
                        base_results[t.id] = "error"
                    elif all(c.outcome is TestOutcome.PASSED for c in cases):
                        base_results[t.id] = "passed"
                    else:
                        base_results[t.id] = "failed"
        except (SandboxError, GitHubError, OSError) as exc:
            errors.append(f"sandbox: base snapshot run failed ({exc.__class__.__name__})")
    update["sandbox_runs"] = records
    update["scratchpad"] = {"base_results": base_results}
    return update


def route_after_sandbox(state: ReviewState) -> str:
    return "test_generator" if state.get("needs_repair") else "evidence_gate"
