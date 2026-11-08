"""Offline end to end: the production GitHub gateway (githubkit + GitHub App auth) against the GitHub
simulator, driving the real review graph with the LLM disabled or scripted - no network, no Docker."""

from __future__ import annotations

import io
import json
import tarfile
from typing import Any

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.store.memory import InMemoryStore

from prreview.domain.models import PullRequestRef
from prreview.graph.builder import checkpoint_serde, compile_graph
from prreview.graph.context import MemoryRecorder, ReviewContext
from prreview.graph.runner import interrupt_id, resume_review, run_review
from prreview.graph.state import ApprovalDecision
from prreview.llm.client import ScriptedLLM
from prreview.observability.langfuse import Tracing
from prreview.sandbox.fake import FakeSandbox
from prreview.sandbox.protocol import StaticScanSpec, ToolOutput
from tests.scenarios import BASE, HEAD, sqli_llm, sqli_sandbox
from tests.sim_support import INSTALLATION_ID, OWNER, app_settings, github_clients, make_sim

BANDIT_B608 = {
    "results": [
        {
            "filename": "app/customers.py",
            "test_id": "B608",
            "test_name": "hardcoded_sql_expressions",
            "issue_severity": "MEDIUM",
            "issue_confidence": "MEDIUM",
            "issue_cwe": {"id": 89},
            "issue_text": "Possible SQL injection vector through string-based query construction.",
            "line_number": 18,
            "line_range": [18],
            "code": '18     query = f"SELECT id, name, email, plan FROM customers WHERE {where}"',
        }
    ]
}


def _seed(payload: dict[str, Any]) -> PullRequestRef:
    """What the queue hands to the graph for a ``pull_request`` webhook."""
    pr, repo = payload["pull_request"], payload["repository"]
    return PullRequestRef(
        installation_id=payload["installation"]["id"],
        repo_id=repo["id"],
        owner=repo["owner"]["login"],
        repo=repo["name"],
        number=pr["number"],
        head_sha=pr["head"]["sha"],
        base_sha="",
        base_ref="",
    )


def _graph() -> Any:
    return compile_graph(checkpointer=InMemorySaver(serde=checkpoint_serde()), store=InMemoryStore())


async def test_llm_disabled_review_of_a_dataset_case_lands_in_the_simulator(settings):
    app, control, receiver = make_sim()
    created = (await control.post("/_sim/pulls", json={"case": "py-sqli-001"})).json()
    ((event, payload),) = receiver.events
    assert event == "pull_request"
    archives: list[bytes] = []

    def bandit(_: StaticScanSpec, archive: bytes) -> dict[str, ToolOutput]:
        archives.append(archive)
        return {"bandit": ToolOutput(exit_code=1, stdout=json.dumps(BANDIT_B608))}

    configured = app_settings(settings, llm_provider="none")
    llm = ScriptedLLM()  # no scripted answers: any LLM call would fail the run
    sandbox = FakeSandbox(static_outputs=bandit)
    ctx = ReviewContext(
        settings=configured,
        github=github_clients(configured, app).for_installation(INSTALLATION_ID),
        llm=llm,
        recorder=MemoryRecorder(),
        sandbox=sandbox,
    )
    result = await run_review(_graph(), ctx, Tracing(configured), run_id="run-sim-1", pr=_seed(payload))

    assert result["status"] == "completed" and result["mode"] == "sast_only"
    assert llm.calls == [] and sandbox.test_calls == []
    with tarfile.open(fileobj=io.BytesIO(archives[0]), mode="r:gz") as tar:
        assert tar.getnames() == [f"{OWNER}-py-sqli-001-{created['head_sha'][:7]}/app/customers.py"]

    state = (await control.get(f"/_sim/pulls/{OWNER}/py-sqli-001/1")).json()
    (check,) = state["check_runs"]
    assert check["status"] == "completed" and check["conclusion"] == "neutral"
    assert check["external_id"] == "run-sim-1" and check["details_url"] == "https://review.example.com/runs/run-sim-1"
    assert [(a["path"], a["start_line"]) for a in check["annotations"]] == [("app/customers.py", 18)]
    assert "LLM disabled by configuration" in check["output"]["summary"]
    (review,) = state["reviews"]
    assert review["state"] == "COMMENTED" and review["commit_id"] == created["head_sha"]
    assert [(c["path"], c["line"]) for c in review["comments"]] == [("app/customers.py", 18)]
    assert "LLM disabled by configuration: static analysis only" in review["body"]


async def test_critical_review_waits_for_the_maintainer_button_then_publishes(settings):
    app, control, receiver = make_sim()
    spec = {"repo": "shop", "title": "Speed up user lookup", "base_files": BASE, "head_files": HEAD}
    created = (await control.post("/_sim/pulls", json=spec)).json()
    configured = app_settings(settings)
    gateway = github_clients(configured, app).for_installation(INSTALLATION_ID)
    ctx = ReviewContext(
        settings=configured, github=gateway, llm=sqli_llm(), recorder=MemoryRecorder(), sandbox=sqli_sandbox()
    )
    graph = _graph()
    result = await run_review(graph, ctx, Tracing(configured), run_id="run-sim-2", pr=_seed(receiver.events[0][1]))
    pending = interrupt_id(result)
    assert pending and result["status"] == "awaiting_approval"
    state = (await control.get(f"/_sim/pulls/{OWNER}/shop/1")).json()
    (check,) = state["check_runs"]
    assert check["conclusion"] == "action_required" and state["reviews"] == []
    assert [a["identifier"] for a in check["actions"]] == ["publish", "publish_comment", "discard"]

    # The maintainer presses "Publish review"; the app checks their permission through the gateway.
    pressed = await control.post(f"/_sim/check-runs/{check['id']}/actions/publish")
    assert pressed.status_code == 200
    event, payload = receiver.events[-1]
    assert event == "check_run" and payload["check_run"]["id"] == result["check_run_id"]
    actor = payload["sender"]["login"]
    assert await gateway.get_permission(OWNER, "shop", actor) == "admin"

    final = await resume_review(
        graph,
        ctx,
        Tracing(configured),
        run_id="run-sim-2",
        pr=result["pr"],
        pending_interrupt_id=pending,
        decision=ApprovalDecision(action=payload["requested_action"]["identifier"], actor=actor),
    )
    assert final["status"] == "completed"
    state = (await control.get(f"/_sim/pulls/{OWNER}/shop/1")).json()
    (review,) = state["reviews"]
    assert review["state"] == "CHANGES_REQUESTED" and review["commit_id"] == created["head_sha"]
    assert (review["comments"][0]["path"], review["comments"][0]["line"]) == ("app/db.py", 6)
    assert "```suggestion" in review["comments"][0]["body"] and f"Publication approved by {actor}" in review["body"]
    assert state["check_runs"][0]["conclusion"] == "failure"


async def test_a_push_while_awaiting_approval_supersedes_the_pending_review(settings):
    app, control, receiver = make_sim()
    spec = {"repo": "shop", "title": "Speed up user lookup", "base_files": BASE, "head_files": HEAD}
    await control.post("/_sim/pulls", json=spec)
    configured = app_settings(settings)
    gateway = github_clients(configured, app).for_installation(INSTALLATION_ID)
    ctx = ReviewContext(
        settings=configured, github=gateway, llm=sqli_llm(), recorder=MemoryRecorder(), sandbox=sqli_sandbox()
    )
    graph = _graph()
    result = await run_review(graph, ctx, Tracing(configured), run_id="run-sim-3", pr=_seed(receiver.events[0][1]))
    # The gateway must see the new head immediately (no stale HTTP cache between the two reads).
    await control.post(f"/_sim/pulls/{OWNER}/shop/1/push")
    assert receiver.events[-1][1]["action"] == "synchronize"
    final = await resume_review(
        graph,
        ctx,
        Tracing(configured),
        run_id="run-sim-3",
        pr=result["pr"],
        pending_interrupt_id=str(interrupt_id(result)),
        decision=ApprovalDecision(action="publish", actor="sim-maintainer"),
    )
    assert final["status"] == "superseded"
    state = (await control.get(f"/_sim/pulls/{OWNER}/shop/1")).json()
    assert state["reviews"] == []
    assert state["check_runs"][0]["conclusion"] == "neutral"
    assert state["check_runs"][0]["output"]["title"] == "Superseded by a newer commit"
