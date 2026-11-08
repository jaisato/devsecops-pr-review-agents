"""Test Generator agent: functional tests for changed symbols + PoC tests for hypotheses."""

from __future__ import annotations

import ast
import os
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

from langgraph.runtime import Runtime

from prreview.domain.fingerprint import short_id
from prreview.domain.models import (
    ChangedSymbol,
    ChangeKind,
    ExploitHypothesis,
    GeneratedTest,
    Language,
    SymbolKind,
    TestPurpose,
)
from prreview.graph.context import ReviewContext
from prreview.graph.nodes._common import gather_limited, usage_entry
from prreview.graph.state import ReviewState
from prreview.guardrails.spotlight import new_nonce, preamble, wrap_untrusted
from prreview.languages import RepoSnapshotInfo, adapter_for
from prreview.languages import treesitter as ts
from prreview.languages.base import TestFramework
from prreview.llm.client import LLMError
from prreview.llm.prompts import numbered, render
from prreview.llm.schemas import GeneratedTestFile
from prreview.logging import get_logger

log = get_logger(__name__)

FRAMEWORK_LABEL = {
    "pytest": "pytest",
    "vitest": "Vitest",
    "jest": "Jest",
    "node-test": "Node.js test runner (node:test)",
}
_TESTABLE_KINDS = {SymbolKind.FUNCTION, SymbolKind.METHOD}


@dataclass
class TestTarget:
    id: str
    purpose: TestPurpose
    symbol: ChangedSymbol
    hypothesis: ExploitHypothesis | None = None


def _importable(symbol: ChangedSymbol, symbols: list[ChangedSymbol]) -> bool:
    if symbol.language is Language.PYTHON:
        return not symbol.name.startswith("_") or symbol.name.startswith("__")
    if symbol.exported:
        return True
    owner = symbol.qualified_name.split(".")[0]
    return any(s.qualified_name == owner and s.exported for s in symbols) or symbol.kind is SymbolKind.METHOD


def select_targets(state: ReviewState, limit: int) -> list[TestTarget]:
    symbols = [s for s in state.get("changed_symbols", []) if s.change is not ChangeKind.DELETED]
    by_key = {(s.path, s.qualified_name): s for s in symbols}
    severity = {f.id: f.severity.rank for f in state.get("llm_findings", [])}
    targets: list[TestTarget] = []
    seen: set[tuple[str, str]] = set()
    hypotheses = sorted(state.get("hypotheses", []), key=lambda h: -severity.get(h.finding_id, 0))
    for hyp in hypotheses:
        symbol = by_key.get((hyp.path, hyp.symbol))
        if symbol is None or not _importable(symbol, symbols) or len(targets) >= max(1, limit // 2 + limit % 2):
            continue
        targets.append(TestTarget(id=f"t:{short_id(hyp.id)}", purpose=TestPurpose.POC, symbol=symbol, hypothesis=hyp))
        seen.add((symbol.path, symbol.qualified_name))
    risk = state.get("scratchpad", {}).get("risk", {})
    order = {"high": 0, "medium": 1, "low": 2}
    functional = [
        s
        for s in symbols
        if s.kind in _TESTABLE_KINDS and _importable(s, symbols) and (s.path, s.qualified_name) not in seen
    ]
    functional.sort(
        key=lambda s: (
            order.get(risk.get(f"{s.path}::{s.qualified_name}", {}).get("risk", "low"), 3),
            s.path,
            s.start_line,
        )
    )
    for symbol in functional:
        if len(targets) >= limit:
            break
        targets.append(
            TestTarget(
                id=f"t:{short_id(symbol.path, symbol.qualified_name)}", purpose=TestPurpose.FUNCTIONAL, symbol=symbol
            )
        )
    return targets


def frameworks(state: ReviewState) -> dict[str, TestFramework]:
    info = RepoSnapshotInfo(paths=state.get("repo_paths", []), manifests=state.get("manifests", {}))
    return {
        "python": adapter_for(Language.PYTHON).detect_framework(info),
        "node": adapter_for(Language.JAVASCRIPT).detect_framework(info),
    }


def syntax_error(code: str, language: Language, path: str) -> str | None:
    if language is Language.PYTHON:
        try:
            ast.parse(code)
        except SyntaxError as exc:
            return f"SyntaxError: {exc.msg} (line {exc.lineno})"
        return None
    grammar = (
        "tsx"
        if path.endswith((".tsx", ".jsx"))
        else ("typescript" if language is Language.TYPESCRIPT else "javascript")
    )
    root = ts.parse(code, grammar)
    return "SyntaxError: the generated test does not parse" if root.has_error else None


def example_test_path(source_path: str, paths: list[str], language: Language) -> str | None:
    if language is Language.PYTHON:
        candidates = [p for p in paths if PurePosixPath(p).name.startswith("test_") and p.endswith(".py")]
    else:
        candidates = [
            p for p in paths if (".test." in p or ".spec." in p or "/__tests__/" in p) and "node_modules" not in p
        ]
    candidates = [p for p in candidates if "ai_generated" not in p and "__ai_tests__" not in p]
    if not candidates:
        return None
    # Character-level prefix on purpose: it also rewards similar file names, not only directories.
    return max(candidates, key=lambda p: (len(os.path.commonprefix([p, source_path])), -len(p)))  # noqa: RUF071


async def _generate(
    ctx: ReviewContext,
    state: ReviewState,
    target: TestTarget,
    framework: TestFramework,
    test_path: str,
    example: str | None,
    previous: GeneratedTest | None,
    failure: str | None,
    iteration: int,
) -> tuple[GeneratedTest | None, dict[str, Any] | None, str | None]:
    symbol = target.symbol
    adapter = adapter_for(symbol.language)
    info = RepoSnapshotInfo(paths=state.get("repo_paths", []), manifests=state.get("manifests", {}))
    nonce = new_nonce()
    content = state.get("head_contents", {}).get(symbol.path, symbol.source)
    focus = set(symbol.changed_lines)
    source_view = (
        numbered(content, focus=focus, max_lines=220)
        if len(content) < 30_000
        else numbered(symbol.source, start=symbol.start_line)
    )
    try:
        result = await ctx.llm.structured(
            task="test_generation",
            tier="strong" if target.purpose is TestPurpose.POC else "fast",
            system=render(
                "test_generation",
                "system",
                preamble=preamble(nonce),
                framework=framework.name,
                framework_label=FRAMEWORK_LABEL[framework.name],
                purpose=target.purpose.value,
            ),
            user=render(
                "test_generation",
                "user",
                nonce=nonce,
                path=symbol.path,
                symbol=symbol.qualified_name,
                kind=symbol.kind.value,
                change=symbol.change.value,
                signature=symbol.signature or "",
                import_hint=adapter.import_hint(symbol.path, test_path, info),
                test_path=test_path,
                hypothesis=target.hypothesis,
                source=wrap_untrusted("source", source_view, nonce),
                example=wrap_untrusted("example_test", example[:3000], nonce) if example else None,
                previous=wrap_untrusted("previous_test", previous.content, nonce) if previous else None,
                failure=wrap_untrusted("sandbox_output", (failure or "")[:4000], nonce) if previous else None,
            ),
            schema=GeneratedTestFile,
            metadata={
                "run_id": state["run_id"],
                "agent": "test_generator",
                "target": target.id,
                "iteration": iteration,
            },
        )
    except LLMError as exc:
        return None, None, f"test_generator[{target.id}]: {exc.__class__.__name__}"
    code = result.value.test_code
    test = GeneratedTest(
        id=target.id,
        path=test_path,
        language=symbol.language,
        framework=framework.name,
        purpose=target.purpose,
        target_symbol=f"{symbol.path}::{symbol.qualified_name}",
        hypothesis_id=target.hypothesis.id if target.hypothesis else None,
        content=code,
        iteration=iteration,
        rationale=result.value.rationale,
    )
    return test, usage_entry("test_generation", result), None


async def test_generator(state: ReviewState, runtime: Runtime[ReviewContext]) -> dict[str, Any]:
    ctx = runtime.context
    iteration = state.get("test_iteration", 0)
    previous = {t.id: t for t in state.get("generated_tests", [])}
    verdicts = state.get("test_verdicts", {})
    detected = frameworks(state)
    paths = state.get("repo_paths", [])
    pr = state["pr"]

    targets = select_targets(state, ctx.settings.max_tests_per_run)
    if iteration > 0:
        targets = [t for t in targets if t.id in verdicts and verdicts[t.id].verdict == "test_bug"]

    examples: dict[str, str | None] = {}
    for target in targets:
        path = example_test_path(target.symbol.path, paths, target.symbol.language)
        if path and path not in examples:
            examples[path] = await ctx.github.get_file_text(pr.owner, pr.repo, path, pr.head_sha)

    used_paths = {t.path for t in previous.values()}

    def plan(target: TestTarget) -> tuple[TestFramework, str]:
        framework = detected[target.symbol.language.ecosystem]
        if target.id in previous:
            return framework, previous[target.id].path
        path = adapter_for(target.symbol.language).test_path_for(target.symbol.path, target.symbol.name, framework)
        if path in used_paths:
            stem, _dot, ext = path.rpartition(".")
            if target.symbol.language is Language.PYTHON:
                path = f"{stem}_{target.id[-6:]}.{ext}"
            else:
                path = path.replace(".ai.test", f".{target.id[-6:]}.ai.test")
        used_paths.add(path)
        return framework, path

    planned = [(t, *plan(t)) for t in targets]
    results = await gather_limited(
        [
            lambda t=t, fw=fw, p=p: _generate(
                ctx,
                state,
                t,
                fw,
                p,
                examples.get(example_test_path(t.symbol.path, paths, t.symbol.language) or ""),
                previous.get(t.id) if iteration > 0 else None,
                verdicts[t.id].failure if iteration > 0 and t.id in verdicts else None,
                iteration,
            )
            for t, fw, p in planned
        ],
        limit=4,
    )
    tests = dict(previous)
    usage: list[dict[str, Any]] = []
    errors: list[str] = []
    for test, use, error in results:
        if error:
            errors.append(error)
        if use:
            usage.append(use)
        if test is not None:
            tests[test.id] = test
    log.info("tests_generated", run_id=state["run_id"], iteration=iteration, count=len(results))
    return {
        "generated_tests": list(tests.values()),
        "test_iteration": iteration + 1,
        "llm_usage": usage,
        "errors": errors,
    }
