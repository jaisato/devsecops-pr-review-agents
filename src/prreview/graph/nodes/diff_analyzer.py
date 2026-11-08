"""Diff Analyzer agent: AST-level change extraction (deterministic) + LLM risk triage."""

from __future__ import annotations

from typing import Any

from langgraph.runtime import Runtime

from prreview.diff.parser import parse_patch
from prreview.domain.models import ChangedSymbol, Hotspot
from prreview.graph.context import ReviewContext
from prreview.graph.nodes._common import usage_entry
from prreview.graph.state import ReviewState
from prreview.guardrails.spotlight import new_nonce, preamble, wrap_untrusted
from prreview.languages import extract_symbols, map_changes_to_symbols
from prreview.languages.base import innermost_symbol
from prreview.languages.hotspots import find_hotspots
from prreview.llm.client import LLMError
from prreview.llm.prompts import render
from prreview.llm.schemas import DiffTriage
from prreview.logging import get_logger
from prreview.repo_config import RepoConfig

log = get_logger(__name__)
MAX_DIFF_CHARS = 60_000


def analyze_files(state: ReviewState) -> tuple[list[ChangedSymbol], list[Hotspot], list[str]]:
    symbols: list[ChangedSymbol] = []
    hotspots: list[Hotspot] = []
    errors: list[str] = []
    head_contents = state.get("head_contents", {})
    base_contents = state.get("base_contents", {})
    for changed in state.get("changed_files", []):
        if not changed.reviewable or changed.language is None or changed.path not in head_contents:
            continue
        try:
            head_syms = extract_symbols(head_contents[changed.path], changed.path, changed.language)
            base_src = base_contents.get(changed.path)
            base_syms = (
                extract_symbols(base_src, changed.previous_path or changed.path, changed.language) if base_src else []
            )
        except (ValueError, RuntimeError) as exc:  # tree-sitter never raises on bad syntax, but be safe
            errors.append(f"diff_analyzer: cannot parse {changed.path}: {exc}")
            continue
        symbols.extend(
            map_changes_to_symbols(
                path=changed.path,
                language=changed.language,
                head_symbols=head_syms,
                base_symbols=base_syms,
                added_lines=changed.added_lines,
                removed_lines=changed.removed_lines,
            )
        )
        lines = parse_patch(changed.patch)
        symbol_for_line = {}
        for line in lines.added:
            sym = innermost_symbol(head_syms, line)
            if sym is not None:
                symbol_for_line[line] = sym.qualified_name
        hotspots.extend(find_hotspots(changed.path, changed.language, lines.added_text, symbol_for_line))
    return symbols, hotspots, errors


async def diff_analyzer(state: ReviewState, runtime: Runtime[ReviewContext]) -> dict[str, Any]:
    ctx = runtime.context
    pr = state["pr"]
    symbols, hotspots, errors = analyze_files(state)
    update: dict[str, Any] = {"changed_symbols": symbols, "hotspots": hotspots, "errors": errors}
    # Triage only serves the AI security review; with the agent disabled no code goes to the LLM here.
    security_enabled = (state.get("config") or RepoConfig()).agents.security
    if state.get("mode") == "sast_only" or not symbols or not security_enabled:
        update["scratchpad"] = {"intent": pr.title, "risk": {}}
        return update

    nonce = new_nonce()
    diff = "\n".join(f"--- {f.path}\n{f.patch}" for f in state.get("changed_files", []) if f.reviewable and f.patch)[
        :MAX_DIFF_CHARS
    ]
    try:
        result = await ctx.llm.structured(
            task="diff_triage",
            tier="fast",
            system=render("diff_triage", "system", preamble=preamble(nonce)),
            user=render(
                "diff_triage",
                "user",
                nonce=nonce,
                repo=pr.full_name,
                number=pr.number,
                pr_text=wrap_untrusted("pull_request", f"Title: {pr.title}\n\n{pr.body[:4000]}", nonce),
                symbols=symbols[:80],
                hotspots=hotspots[:60],
                diff=wrap_untrusted("diff", diff, nonce),
            ),
            schema=DiffTriage,
            metadata={"run_id": state["run_id"], "agent": "diff_analyzer"},
        )
    except LLMError as exc:
        log.warning("diff_triage_failed", error=str(exc))
        update["errors"] = [*errors, f"diff_analyzer: LLM triage unavailable ({exc.__class__.__name__})"]
        update["scratchpad"] = {"intent": pr.title, "risk": {}}
        return update

    known = {(s.path, s.qualified_name) for s in symbols}
    risk = {
        f"{r.path}::{r.qualified_name}": {"risk": r.risk, "reasons": r.reasons}
        for r in result.value.risky_symbols
        if (r.path, r.qualified_name) in known
    }
    update["scratchpad"] = {
        "intent": result.value.intent,
        "security_relevant": result.value.security_relevant,
        "risk": risk,
    }
    update["llm_usage"] = [usage_entry("diff_triage", result)]
    return update
