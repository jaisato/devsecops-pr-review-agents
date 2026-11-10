"""A blocking review must not outlive the findings behind it: GitHub keeps a "changes requested" review
blocking until it is dismissed. It must not be lifted either by a review that may have missed something."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.store.memory import InMemoryStore

from prreview.domain.models import PullRequestRef
from prreview.github.fake import FakeGitHub
from prreview.github.gateway import GitHubError
from prreview.graph.builder import checkpoint_serde, compile_graph
from prreview.graph.context import MemoryRecorder, ReviewContext
from prreview.graph.nodes import synthesizer
from prreview.graph.nodes.synthesizer import results_may_be_partial
from prreview.graph.runner import interrupt_id, resume_review, run_review
from prreview.graph.state import ApprovalDecision
from prreview.observability.langfuse import Tracing
from prreview.sandbox.fake import FakeSandbox
from tests.scenarios import BASE, HEAD, quiet_llm, sqli_github, sqli_llm, sqli_sandbox

FIXED = {**BASE, "app/db.py": BASE["app/db.py"] + "\n\ndef ping(conn):\n    return conn is not None\n"}
PR = PullRequestRef(
    installation_id=1, repo_id=42, owner="acme", repo="shop", number=7, head_sha="", base_sha="", base_ref="main"
)
Blocked = tuple[FakeGitHub, MemoryRecorder, Any, dict[str, Any]]


async def _review(settings, gh, recorder, graph, *, run_id: str, approve: str | None = None, **context: Any) -> Any:
    """One review run; ``approve`` is the maintainer's answer when the run waits for approval."""
    context.setdefault("llm", quiet_llm())
    context.setdefault("sandbox", FakeSandbox())
    ctx = ReviewContext(settings=settings, github=gh, recorder=recorder, **context)
    result = await run_review(graph, ctx, Tracing(settings), run_id=run_id, pr=PR)
    if approve is None:
        return result
    return await resume_review(
        graph,
        ctx,
        Tracing(settings),
        run_id=run_id,
        pr=result["pr"],
        pending_interrupt_id=interrupt_id(result),
        decision=ApprovalDecision(action=approve, actor="maintainer"),  # type: ignore[arg-type]
    )


def _vulnerable() -> dict[str, Any]:
    return {"llm": sqli_llm(), "sandbox": sqli_sandbox()}


def _audited(recorder: MemoryRecorder, event: str) -> list[tuple[dict[str, Any], str | None]]:
    return [(payload, run_id) for name, payload, run_id, _actor in recorder.events if name == event]


@pytest.fixture
async def blocked(settings) -> Blocked:
    """A pull request on which a maintainer published this app's REQUEST_CHANGES review."""
    gh, recorder = sqli_github(), MemoryRecorder()
    graph = compile_graph(checkpointer=InMemorySaver(serde=checkpoint_serde()), store=InMemoryStore())
    await _review(settings, gh, recorder, graph, run_id="run-blocking", approve="publish", **_vulnerable())
    (blocking,) = gh.reviews
    assert blocking["state"] == "CHANGES_REQUESTED"
    return gh, recorder, graph, blocking


async def test_a_clean_re_review_withdraws_the_earlier_block(settings, blocked: Blocked) -> None:
    gh, recorder, graph, blocking = blocked
    head = gh.push("acme", "shop", 7, FIXED)
    result = await _review(settings, gh, recorder, graph, run_id="run-again")

    assert result["status"] == "completed" and result["errors"] == []
    clean = gh.reviews[-1]
    assert clean["event"] == "COMMENT" and clean["state"] == "COMMENTED"
    assert blocking["state"] == "DISMISSED" and head[:7] in blocking["dismissed"]
    assert _audited(recorder, "review_dismissed") == [
        ({"review_ids": [blocking["id"]], "superseded_by": clean["id"]}, "run-again")
    ]
    assert gh.check_runs[result["check_run_id"]]["conclusion"] == "success"


async def test_a_re_review_that_may_be_partial_leaves_the_block_and_says_so(settings, blocked: Blocked) -> None:
    gh, recorder, graph, blocking = blocked
    gh.push("acme", "shop", 7, FIXED)
    # Without the sandbox the static analysis tools did not run: "nothing found" proves little.
    result = await _review(settings, gh, recorder, graph, run_id="run-again", sandbox=None)

    assert result["status"] == "completed" and result["errors"]
    assert blocking["state"] == "CHANGES_REQUESTED" and "dismissed" not in blocking
    assert gh.reviews[-1]["event"] == "COMMENT"
    assert "An earlier review by this app still requests changes" in gh.reviews[-1]["body"]
    assert _audited(recorder, "review_dismissed") == []


async def test_only_this_app_s_own_blocking_reviews_are_withdrawn(settings, blocked: Blocked) -> None:
    gh, recorder, graph, blocking = blocked
    human = gh.add_review("acme", "shop", 7, login="maintainer")
    other_app = gh.add_review("acme", "shop", 7, login="another-reviewer[bot]", kind="Bot")
    gh.push("acme", "shop", 7, FIXED)
    await _review(settings, gh, recorder, graph, run_id="run-again")

    states = {review["id"]: review["state"] for review in gh.reviews}
    assert states[blocking["id"]] == "DISMISSED"
    assert states[human] == states[other_app] == "CHANGES_REQUESTED"


async def test_a_re_review_that_still_requests_changes_keeps_every_block(settings, blocked: Blocked) -> None:
    gh, recorder, graph, blocking = blocked
    gh.push("acme", "shop", 7, {**HEAD, "notes.py": "x = 1\n"})
    await _review(settings, gh, recorder, graph, run_id="run-again", approve="publish", **_vulnerable())

    assert [review["state"] for review in gh.reviews] == ["CHANGES_REQUESTED", "CHANGES_REQUESTED"]
    assert _audited(recorder, "review_dismissed") == []


async def test_a_maintainer_s_comment_only_decision_withdraws_the_earlier_block(settings, blocked: Blocked) -> None:
    gh, recorder, graph, blocking = blocked
    # The same commit is reviewed again (/ai-review rerun) and the maintainer publishes it without blocking.
    await _review(settings, gh, recorder, graph, run_id="run-again", approve="publish_comment", **_vulnerable())

    assert gh.reviews[-1]["event"] == "COMMENT"
    assert blocking["state"] == "DISMISSED"


async def test_all_earlier_blocks_are_withdrawn_at_once(settings, blocked: Blocked) -> None:
    gh, recorder, graph, blocking = blocked
    gh.push("acme", "shop", 7, {**HEAD, "notes.py": "x = 1\n"})
    await _review(settings, gh, recorder, graph, run_id="run-second", approve="publish", **_vulnerable())
    gh.push("acme", "shop", 7, FIXED)
    await _review(settings, gh, recorder, graph, run_id="run-again")

    assert [review["state"] for review in gh.reviews] == ["DISMISSED", "DISMISSED", "COMMENTED"]
    ((payload, _run),) = _audited(recorder, "review_dismissed")
    assert payload["review_ids"] == [gh.reviews[0]["id"], gh.reviews[1]["id"]]


async def test_a_push_during_publication_keeps_the_block_for_the_next_review(settings, blocked: Blocked) -> None:
    gh, recorder, graph, blocking = blocked
    gh.push("acme", "shop", 7, FIXED)
    gh.after_review_hooks.append(lambda owner, repo, number: gh.push(owner, repo, number, {**HEAD, "x.py": "y = 1\n"}))
    result = await _review(settings, gh, recorder, graph, run_id="run-again")

    # The clean review describes a commit that is no longer the head: it must not lift anything.
    assert result["status"] == "superseded"
    assert blocking["state"] == "CHANGES_REQUESTED"


async def test_a_dismissal_github_refuses_does_not_fail_the_review(settings, blocked: Blocked, monkeypatch) -> None:
    gh, recorder, graph, blocking = blocked

    async def refuse(*_args: Any) -> None:
        raise GitHubError("403: Resource not accessible by integration")

    monkeypatch.setattr(gh, "dismiss_review", refuse)
    gh.push("acme", "shop", 7, FIXED)
    result = await _review(settings, gh, recorder, graph, run_id="run-again")

    assert result["status"] == "completed" and gh.reviews[-1]["event"] == "COMMENT"
    assert blocking["state"] == "CHANGES_REQUESTED"
    check = gh.check_runs[result["check_run_id"]]
    assert check["conclusion"] == "success"
    assert "could not be dismissed automatically" in check["output"]["summary"]
    assert _audited(recorder, "review_dismissal_failed") == [({"review_ids": [blocking["id"]]}, "run-again")]
    assert _audited(recorder, "review_dismissed") == []


async def test_reviews_that_cannot_be_listed_do_not_fail_the_review(settings, blocked: Blocked, monkeypatch) -> None:
    gh, recorder, graph, blocking = blocked

    async def unavailable(*_args: Any) -> list[dict[str, Any]]:
        raise GitHubError("502: Bad Gateway")

    monkeypatch.setattr(gh, "list_reviews", unavailable)
    gh.push("acme", "shop", 7, FIXED)
    result = await _review(settings, gh, recorder, graph, run_id="run-again")

    assert result["status"] == "completed" and gh.reviews[-1]["event"] == "COMMENT"
    assert blocking["state"] == "CHANGES_REQUESTED"


@pytest.mark.parametrize("call", ["list_reviews", "dismiss_review"])
async def test_a_github_call_that_hangs_does_not_hold_the_review_back(
    settings, blocked: Blocked, monkeypatch, call: str
) -> None:
    gh, recorder, graph, blocking = blocked

    async def hang(*_args: Any) -> Any:
        await asyncio.sleep(3600)

    monkeypatch.setattr(gh, call, hang)
    monkeypatch.setattr(synthesizer, "WITHDRAWAL_LISTING_TIMEOUT_S", 0.01)
    monkeypatch.setattr(synthesizer, "WITHDRAWAL_BUDGET_S", 0.01)
    gh.push("acme", "shop", 7, FIXED)
    result = await _review(settings, gh, recorder, graph, run_id="run-again")

    assert result["status"] == "completed" and gh.reviews[-1]["event"] == "COMMENT"
    assert gh.check_runs[result["check_run_id"]]["conclusion"] == "success"
    assert blocking["state"] == "CHANGES_REQUESTED"


async def test_all_the_dismissals_share_one_time_budget(settings, blocked: Blocked, monkeypatch) -> None:
    gh, recorder, graph, blocking = blocked
    gh.push("acme", "shop", 7, {**HEAD, "notes.py": "x = 1\n"})
    await _review(settings, gh, recorder, graph, run_id="run-second", approve="publish", **_vulnerable())
    earlier = [review["id"] for review in gh.reviews]
    attempted: list[int] = []

    async def hang(_owner: str, _repo: str, _number: int, review_id: int, _message: str) -> None:
        attempted.append(review_id)
        await asyncio.sleep(3600)

    monkeypatch.setattr(gh, "dismiss_review", hang)
    monkeypatch.setattr(synthesizer, "WITHDRAWAL_BUDGET_S", 0.01)
    gh.push("acme", "shop", 7, FIXED)
    result = await _review(settings, gh, recorder, graph, run_id="run-again")

    # Many hanging dismissals, one after another, would use up the time the node has to finish the Check Run.
    assert attempted == earlier[:1], "once the budget is spent the next dismissal must not start"
    assert result["status"] == "completed"
    check = gh.check_runs[result["check_run_id"]]
    assert check["conclusion"] == "success" and "could not be dismissed automatically" in check["output"]["summary"]
    assert _audited(recorder, "review_dismissal_failed") == [({"review_ids": earlier}, "run-again")]


async def test_a_review_with_nothing_to_withdraw_says_nothing_about_it(settings) -> None:
    gh, recorder = sqli_github(), MemoryRecorder()
    graph = compile_graph(checkpointer=InMemorySaver(serde=checkpoint_serde()), store=InMemoryStore())
    gh.push("acme", "shop", 7, FIXED)
    result = await _review(settings, gh, recorder, graph, run_id="run-first", sandbox=None)

    assert result["status"] == "completed"
    assert "earlier review" not in gh.reviews[-1]["body"]
    assert _audited(recorder, "review_dismissed") == []


@pytest.mark.parametrize(
    ("state", "llm_provider", "partial"),
    [
        ({}, "fake", False),
        ({"mode": "full", "errors": []}, "fake", False),
        ({"errors": ["static_scan: no sandbox configured; SAST and secret scanning skipped"]}, "fake", True),
        ({"mode": "sast_only"}, "fake", True),  # the monthly LLM budget ran out
        ({"mode": "sast_only"}, "none", False),  # no LLM by configuration: this is the whole review
        ({"scratchpad": {"coverage_gaps": ["big.py, whole file (over 200000 characters)"]}}, "fake", True),
        ({"scratchpad": {"injection_suspected": True}}, "fake", True),
        ({"scratchpad": {"prompt_injection_detected": True}}, "fake", True),
    ],
)
def test_a_review_knows_when_it_may_have_missed_something(
    settings, state: dict[str, Any], llm_provider: str, partial: bool
) -> None:
    configured = settings.model_copy(update={"llm_provider": llm_provider})
    assert results_may_be_partial({"run_id": "run", "pr": PR, **state}, configured) is partial  # type: ignore[typeddict-item]
