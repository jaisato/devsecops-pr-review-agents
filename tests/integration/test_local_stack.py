"""The local stack in one process: GitHub simulator -> api webhook -> admission (Postgres) -> review graph
(PostgresSaver) -> production GitHub gateway -> simulator, then the maintainer's buttons and commands."""

from __future__ import annotations

import json
import uuid

import httpx
import pytest

from prreview.api.app import create_app
from prreview.persistence import repository as repo
from prreview.queue.inline import InlineControl, InlineEnqueuer
from prreview.queue.resources import close_resources, create_resources
from prreview.sandbox.fake import FakeSandbox
from prreview.sandbox.protocol import ToolOutput
from tests.e2e.test_github_sim_e2e import BANDIT_B608
from tests.scenarios import BASE, HEAD, sqli_llm, sqli_sandbox
from tests.sim_support import app_settings, github_clients, make_sim

pytestmark = pytest.mark.integration


@pytest.fixture
async def local_stack(migrated_settings):
    """Like docker-compose.dev.yml, with in-process transports instead of the Docker network."""
    # A fresh installation per test keeps the daily quota of the shared test database out of the way.
    sim_app, control, _ = make_sim(owner="acme", installation_id=uuid.uuid4().int % 10**9)
    settings = app_settings(migrated_settings)
    res = await create_resources(
        settings,
        github=github_clients(settings, sim_app),
        llm_factory=sqli_llm,
        sandbox_factory=sqli_sandbox,
        extra={"osv": None},
    )
    enqueuer = InlineEnqueuer(res)
    control_plane = InlineControl(res, enqueuer)
    api = create_app(settings, sessions=res.sessions, enqueuer=enqueuer, control=control_plane, open_queue=False)
    sim_app.state.service.sender.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=api))
    try:
        yield control, res, control_plane
    finally:
        await control.aclose()
        await close_resources(res)


async def test_pull_request_approval_buttons_and_commands_through_the_whole_stack(local_stack):
    control, res, control_plane = local_stack
    spec = {"repo": "shop", "title": "Speed up user lookup", "base_files": BASE, "head_files": HEAD}
    opened = (await control.post("/_sim/pulls", json=spec)).json()
    assert opened["delivery"]["ok"] and opened["delivery"]["outcome"] == "queued", opened["delivery"]

    state = (await control.get("/_sim/pulls/acme/shop/1")).json()
    (check,) = state["check_runs"]
    assert check["conclusion"] == "action_required" and state["reviews"] == []
    async with res.sessions() as session:
        run = await repo.run_by_check_run(session, check["id"])
        assert run is not None and run.status == "awaiting_approval" and run.repo_full_name == "acme/shop"

    # The maintainer clicks "Publish review": check_run webhook -> permission check -> resume.
    pressed = (await control.post(f"/_sim/check-runs/{check['id']}/actions/publish")).json()
    assert pressed["delivery"]["outcome"] == "action dispatched" and control_plane.outcomes[-1] == "resumed"
    state = (await control.get("/_sim/pulls/acme/shop/1")).json()
    (review,) = state["reviews"]
    assert review["state"] == "CHANGES_REQUESTED" and review["comments"][0]["line"] == 6
    assert state["check_runs"][0]["conclusion"] == "failure"
    async with res.sessions() as session:
        stored = await repo.get_run(session, run.id)
        assert stored is not None and stored.status == "completed" and stored.review_id == review["id"]

    # Slash commands come back as bot comments through the gateway.
    commented = (await control.post("/_sim/pulls/acme/shop/1/comments", json={"body": "/ai-review help"})).json()
    assert commented["delivery"]["outcome"] == "command dispatched" and control_plane.outcomes[-1] == "help"
    comments = (await control.get("/_sim/pulls/acme/shop/1")).json()["comments"]
    assert comments[-1]["user"]["type"] == "Bot" and "/ai-review approve" in comments[-1]["body"]

    # A new commit is reviewed again; the replayed button of the old run no longer applies.
    pushed = (await control.post("/_sim/pulls/acme/shop/1/push")).json()
    assert pushed["delivery"]["outcome"] == "queued"
    again = (await control.post(f"/_sim/check-runs/{check['id']}/actions/publish")).json()
    assert again["delivery"]["outcome"] == "action dispatched"
    assert control_plane.outcomes[-1] == "no pending approval"
    runs = (await control.get("/_sim/pulls/acme/shop/1")).json()["check_runs"]
    assert len(runs) == 2 and runs[0]["head_sha"] == pushed["head_sha"]


async def test_dataset_case_with_the_llm_disabled(local_stack):
    control, res, _ = local_stack
    res.settings = res.settings.model_copy(update={"llm_provider": "none"})
    res.llm_factory = None  # the worker's default LangChainLLM: it must never be called
    res.sandbox_factory = lambda: FakeSandbox(
        static_outputs={"bandit": ToolOutput(exit_code=1, stdout=json.dumps(BANDIT_B608))}
    )
    opened = (await control.post("/_sim/pulls", json={"case": "py-sqli-001"})).json()
    assert opened["delivery"]["outcome"] == "queued"
    state = (await control.get("/_sim/pulls/acme/py-sqli-001/1")).json()
    (check,) = state["check_runs"]
    assert check["conclusion"] == "neutral" and len(check["annotations"]) == 1
    assert "LLM disabled by configuration" in state["reviews"][0]["body"]
    async with res.sessions() as session:
        run = await repo.run_by_check_run(session, check["id"])
        assert run is not None and run.status == "completed" and run.mode == "sast_only" and run.cost_usd == 0
