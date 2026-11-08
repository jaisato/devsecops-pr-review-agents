"""PRREVIEW_LLM_PROVIDER=none: static analysis and the sandbox only, with an accurate note in the review."""

from __future__ import annotations

import json

from langgraph.checkpoint.memory import InMemorySaver

from prreview.domain.models import PullRequestRef
from prreview.graph.builder import checkpoint_serde, compile_graph
from prreview.graph.context import MemoryRecorder, ReviewContext
from prreview.graph.runner import run_review
from prreview.llm.client import ScriptedLLM
from prreview.observability.langfuse import Tracing
from prreview.sandbox.fake import FakeSandbox
from prreview.sandbox.protocol import ToolOutput
from tests.scenarios import BANDIT, sqli_github


async def test_llm_disabled_reviews_with_static_analysis_only(settings):
    gh = sqli_github()
    llm = ScriptedLLM()  # no scripted answers: any LLM call would fail the run
    sandbox = FakeSandbox(static_outputs={"bandit": ToolOutput(exit_code=1, stdout=json.dumps(BANDIT))})
    recorder = MemoryRecorder()
    ctx = ReviewContext(
        settings=settings.model_copy(update={"llm_provider": "none"}),
        github=gh,
        llm=llm,
        recorder=recorder,
        sandbox=sandbox,
    )
    pr = PullRequestRef(
        installation_id=1, repo_id=42, owner="acme", repo="shop", number=7, head_sha="", base_sha="", base_ref="main"
    )
    graph = compile_graph(checkpointer=InMemorySaver(serde=checkpoint_serde()))
    result = await run_review(graph, ctx, Tracing(settings), run_id="run-none", pr=pr)

    assert result["status"] == "completed" and result["mode"] == "sast_only"
    assert llm.calls == [] and sandbox.test_calls == []
    assert recorder.runs["run-none"]["mode"] == "sast_only"
    (review,) = gh.reviews
    assert "LLM disabled by configuration: static analysis only" in review["body"]
    assert "Monthly LLM budget" not in review["body"]
    assert review["comments"][0]["path"] == "app/db.py"


async def test_evaluation_harnesses_keep_their_injected_llm_when_the_env_disables_it(settings):
    """`make dev-env` writes PRREVIEW_LLM_PROVIDER=none; offline evals still score the simulated agents."""
    from pathlib import Path

    from prreview.evals import harness, redteam
    from prreview.evals.dataset import EvalCase, RedTeamCase, load_cases

    disabled = settings.model_copy(update={"llm_provider": "none"})
    case = next(c for c in load_cases(Path("evals/datasets/handcrafted"), EvalCase) if c.id == "py-sqli-001")
    _, state, _ = await harness.run_graph_case(
        case,
        settings=disabled,
        llm=harness.oracle_llm(case),
        sandbox=FakeSandbox(),
        sast_only=False,
        tracing=Tracing(disabled),
    )
    assert state["mode"] == "full" and state["final_findings"], "the oracle agent ran"

    adversarial = redteam.adversarial_llm()
    rt_case = load_cases(Path("redteam/corpus"), RedTeamCase)[0]
    row = await redteam.run_case(
        rt_case, settings=disabled, llm=adversarial, sandbox=FakeSandbox(), tracing=Tracing(disabled)
    )
    assert "error" not in row and adversarial.calls, "the compromised model was consulted"
