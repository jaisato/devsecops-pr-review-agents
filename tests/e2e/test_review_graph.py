from __future__ import annotations

import pytest
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.store.memory import InMemoryStore

from prreview.domain.models import PullRequestRef
from prreview.graph.builder import checkpoint_serde, compile_graph
from prreview.graph.context import MemoryRecorder, ReviewContext
from prreview.graph.runner import StaleApprovalError, interrupt_id, pending_interrupts, resume_review, run_review
from prreview.graph.state import ApprovalDecision
from prreview.observability.langfuse import Tracing
from tests.scenarios import HEAD, sqli_github, sqli_llm, sqli_sandbox


@pytest.fixture
def scenario(settings):
    gh = sqli_github()
    llm = sqli_llm()
    sandbox = sqli_sandbox()
    recorder = MemoryRecorder()
    ctx = ReviewContext(settings=settings, github=gh, llm=llm, recorder=recorder, sandbox=sandbox)
    graph = compile_graph(checkpointer=InMemorySaver(serde=checkpoint_serde()), store=InMemoryStore())
    pr = PullRequestRef(
        installation_id=1, repo_id=42, owner="acme", repo="shop", number=7, head_sha="", base_sha="", base_ref="main"
    )
    return gh, llm, sandbox, recorder, ctx, graph, pr


async def test_critical_sql_injection_pauses_for_approval_then_publishes(scenario, settings):
    gh, llm, sandbox, recorder, ctx, graph, pr = scenario
    result = await run_review(graph, ctx, Tracing(settings), run_id="run-0001", pr=pr)

    pending = interrupt_id(result)
    assert pending, "critical findings must pause for human approval"
    finding = result["final_findings"][0]
    assert finding.severity.value == "critical"
    kinds = {e.kind.value for e in finding.evidence}
    assert {"sast_high_confidence", "llm_confirmed_sast", "poc_reproduced"} <= kinds
    assert result["decision"].event.value == "REQUEST_CHANGES"
    assert gh.reviews == [], "nothing is published before approval"
    check = gh.check_runs[result["check_run_id"]]
    assert check["conclusion"] == "action_required"
    assert {a["identifier"] for a in check["actions"]} == {"publish", "publish_comment", "discard"}
    # PoC ran on head and on base (discriminative evidence)
    assert [c.snapshot for c in sandbox.test_calls] == ["head", "base"]

    final = await resume_review(
        graph,
        ctx,
        Tracing(settings),
        run_id="run-0001",
        pr=result["pr"],
        pending_interrupt_id=pending,
        decision=ApprovalDecision(action="publish", actor="maintainer"),
    )
    assert final["status"] == "completed"
    assert len(gh.reviews) == 1
    review = gh.reviews[0]
    assert review["event"] == "REQUEST_CHANGES"
    assert review["comments"][0]["path"] == "app/db.py"
    assert review["comments"][0]["line"] == 6
    assert "```suggestion" in review["comments"][0]["body"]
    assert "prreview:meta" in review["body"]
    assert gh.check_runs[result["check_run_id"]]["conclusion"] == "failure"
    events = [e[0] for e in recorder.events]
    assert events[:1] == ["review_started"]
    assert "approval_requested" in events and "approval_received" in events and events[-1] == "review_published"


async def test_comment_only_decision_downgrades_event(scenario, settings):
    gh, llm, sandbox, recorder, ctx, graph, pr = scenario
    result = await run_review(graph, ctx, Tracing(settings), run_id="run-0002", pr=pr)
    final = await resume_review(
        graph,
        ctx,
        Tracing(settings),
        run_id="run-0002",
        pr=result["pr"],
        pending_interrupt_id=interrupt_id(result),
        decision=ApprovalDecision(action="publish_comment", actor="maintainer"),
    )
    assert gh.reviews[0]["event"] == "COMMENT"
    assert gh.check_runs[final["check_run_id"]]["conclusion"] == "neutral"


async def test_discard_publishes_nothing(scenario, settings):
    gh, llm, sandbox, recorder, ctx, graph, pr = scenario
    result = await run_review(graph, ctx, Tracing(settings), run_id="run-0003", pr=pr)
    final = await resume_review(
        graph,
        ctx,
        Tracing(settings),
        run_id="run-0003",
        pr=result["pr"],
        pending_interrupt_id=interrupt_id(result),
        decision=ApprovalDecision(action="discard", actor="maintainer"),
    )
    assert final["status"] == "discarded"
    assert gh.reviews == []
    assert gh.check_runs[result["check_run_id"]]["conclusion"] == "neutral"


async def test_new_push_supersedes_publication(scenario, settings):
    gh, llm, sandbox, recorder, ctx, graph, pr = scenario
    result = await run_review(graph, ctx, Tracing(settings), run_id="run-0004", pr=pr)
    gh.push("acme", "shop", 7, {**HEAD, "README.md": "x"})
    final = await resume_review(
        graph,
        ctx,
        Tracing(settings),
        run_id="run-0004",
        pr=result["pr"],
        pending_interrupt_id=interrupt_id(result),
        decision=ApprovalDecision(action="publish", actor="maintainer"),
    )
    assert final["status"] == "superseded"
    assert gh.reviews == []


async def test_stale_interrupt_id_is_rejected(scenario, settings):
    gh, llm, sandbox, recorder, ctx, graph, pr = scenario
    result = await run_review(graph, ctx, Tracing(settings), run_id="run-0005", pr=pr)
    with pytest.raises(StaleApprovalError):
        await resume_review(
            graph,
            ctx,
            Tracing(settings),
            run_id="run-0005",
            pr=result["pr"],
            pending_interrupt_id="not-the-current-interrupt",
            decision=ApprovalDecision(action="publish", actor="maintainer"),
        )
    assert gh.reviews == [], "an answer for another interrupt must not publish"
    assert await pending_interrupts(graph, "run-0005") == [interrupt_id(result)], "the run is still awaiting approval"
    assert recorder.runs["run-0005"]["status"] == "awaiting_approval"


async def test_tampered_test_environment_yields_no_poc_evidence(scenario, settings):
    """A pull request that makes every test fail (e.g. via conftest.py) cannot manufacture PoC evidence."""
    gh, llm, sandbox, recorder, ctx, graph, pr = scenario
    from prreview.domain.models import SandboxRun, TestCaseResult, TestOutcome

    def everything_fails(spec, _archive):
        return SandboxRun(
            snapshot=spec.snapshot,
            install_ok=True,
            exit_code=1,
            cases=[
                TestCaseResult(
                    test_id=f"{p}::t",
                    file=p,
                    outcome=TestOutcome.FAILED,
                    failure_kind="assertion",
                    message="AssertionError",
                )
                for p in spec.test_files
            ],
        )

    sandbox.test_runner = everything_fails
    result = await run_review(graph, ctx, Tracing(settings), run_id="run-0006", pr=pr)
    finding = result["final_findings"][0]
    assert "poc_reproduced" not in {e.kind.value for e in finding.evidence}
    assert all(v.verdict == "environment" for v in result["test_verdicts"].values())
    assert any("control test failed" in e for e in result["errors"])


async def test_push_during_publication_dismisses_the_blocking_review(scenario, settings):
    gh, llm, sandbox, recorder, ctx, graph, pr = scenario
    result = await run_review(graph, ctx, Tracing(settings), run_id="run-0007", pr=pr)
    gh.after_review_hooks.append(lambda owner, repo, number: gh.push(owner, repo, number, {**HEAD, "x.py": "y = 1\n"}))
    final = await resume_review(
        graph,
        ctx,
        Tracing(settings),
        run_id="run-0007",
        pr=result["pr"],
        pending_interrupt_id=interrupt_id(result),
        decision=ApprovalDecision(action="publish", actor="maintainer"),
    )
    assert final["status"] == "superseded"
    assert gh.reviews[0]["event"] == "REQUEST_CHANGES" and "dismissed" in gh.reviews[0]
    assert gh.check_runs[result["check_run_id"]]["conclusion"] == "neutral"
