"""Graph-level regression tests for the PR #1 review findings (graph nodes and LLM layer)."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx
from langchain_google_genai.chat_models import ChatGoogleGenerativeAIError, GoogleRateLimitError
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.store.memory import InMemoryStore

from prreview.domain.models import PullRequestRef
from prreview.graph import builder
from prreview.graph.builder import checkpoint_serde, compile_graph
from prreview.graph.context import MemoryRecorder, ReviewContext
from prreview.graph.runner import interrupt_id, resume_review, run_review
from prreview.graph.state import ApprovalDecision
from prreview.llm.client import ScriptedLLM
from prreview.observability.langfuse import Tracing
from tests.scenarios import sqli_github, sqli_llm, sqli_sandbox

PR = PullRequestRef(
    installation_id=1, repo_id=42, owner="acme", repo="shop", number=7, head_sha="", base_sha="", base_ref="main"
)


def _build(settings, gh, llm, *, sandbox=None, recorder=None, store=None):
    recorder = recorder if recorder is not None else MemoryRecorder()
    ctx = ReviewContext(
        settings=settings,
        github=gh,
        llm=llm,
        recorder=recorder,
        sandbox=sandbox if sandbox is not None else sqli_sandbox(),
    )
    graph = compile_graph(checkpointer=InMemorySaver(serde=checkpoint_serde()), store=store or InMemoryStore())
    return ctx, graph, recorder


async def _approve(graph, ctx, settings, result, run_id: str, action: str = "publish") -> dict[str, Any]:
    return await resume_review(
        graph,
        ctx,
        Tracing(settings),
        run_id=run_id,
        pr=result["pr"],
        pending_interrupt_id=interrupt_id(result),
        decision=ApprovalDecision(action=action, actor="maintainer"),  # type: ignore[arg-type]
    )


def _raises(error: Exception):
    def responder(system: str, user: str, schema: type) -> Any:
        raise error

    return responder


# --------------------------------------------------------------------------- gr1


async def test_provider_error_in_summary_after_approval_still_publishes(settings):
    gh, llm = sqli_github(), sqli_llm()
    llm.responses["summary"] = [_raises(ChatGoogleGenerativeAIError("Error calling model (RESOURCE_EXHAUSTED): 429"))]
    ctx, graph, recorder = _build(settings, gh, llm)
    result = await run_review(graph, ctx, Tracing(settings), run_id="run-gr1a", pr=PR)
    final = await _approve(graph, ctx, settings, result, "run-gr1a")

    assert final["status"] == "completed" and recorder.runs["run-gr1a"]["status"] == "completed"
    (review,) = gh.reviews
    assert review["event"] == "REQUEST_CHANGES"
    assert "summary is unavailable" in review["body"]
    assert gh.check_runs[result["check_run_id"]]["conclusion"] == "failure"


async def test_unexpected_summary_error_does_not_lose_the_approval(settings):
    gh, llm = sqli_github(), sqli_llm()
    llm.responses["summary"] = [_raises(RuntimeError("template bug"))]
    ctx, graph, _ = _build(settings, gh, llm)
    result = await run_review(graph, ctx, Tracing(settings), run_id="run-gr1b", pr=PR)
    final = await _approve(graph, ctx, settings, result, "run-gr1b")
    assert final["status"] == "completed" and len(gh.reviews) == 1


async def test_provider_errors_in_every_agent_degrade_the_review(settings):
    gh = sqli_github()
    llm = ScriptedLLM(
        {
            "diff_triage": _raises(GoogleRateLimitError("429 RESOURCE_EXHAUSTED")),
            "security_review": _raises(httpx.ReadTimeout("read timed out")),
            "test_generation": _raises(TimeoutError()),
            "failure_classification": _raises(ConnectionResetError()),
            "summary": _raises(ChatGoogleGenerativeAIError("503 UNAVAILABLE")),
        }
    )
    ctx, graph, recorder = _build(settings, gh, llm)
    result = await run_review(graph, ctx, Tracing(settings), run_id="run-gr1c", pr=PR)

    assert result["status"] == "completed" and len(gh.reviews) == 1
    errors = "\n".join(result["errors"])
    assert "LLM triage unavailable (LLMUnavailableError)" in errors
    assert "LLM unavailable (LLMUnavailableError)" in errors
    assert "test_generator[" in errors
    assert result["final_findings"], "static analysis results are still published"


async def test_slow_llm_gives_up_before_the_node_timeout(settings, monkeypatch):
    monkeypatch.setitem(builder.NODE_TIMEOUT_S, "security_review", 3.0)
    monkeypatch.setitem(builder.LLM_BUDGET_S, "security_review", 0.2)

    class SlowSecurityAgent(ScriptedLLM):
        async def structured(self, **kwargs: Any) -> Any:
            if kwargs["task"] == "security_review":
                await asyncio.sleep(30)
            return await super().structured(**kwargs)

    gh = sqli_github()
    llm = SlowSecurityAgent(sqli_llm().responses)
    ctx, graph, _ = _build(settings, gh, llm)
    result = await run_review(graph, ctx, Tracing(settings), run_id="run-gr1d", pr=PR)

    assert result["status"] == "completed" and len(gh.reviews) == 1
    assert any("security_review[g1]: LLM unavailable" in e for e in result["errors"])
