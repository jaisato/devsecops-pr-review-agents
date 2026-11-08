"""Walking skeleton on a real Postgres: webhook -> admission -> LangGraph (PostgresSaver) -> GitHub."""

from __future__ import annotations

import json
import uuid

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from prreview.api.app import create_app
from prreview.github.fake import FakeGitHubFactory
from prreview.github.webhook_security import sign
from prreview.persistence import repository as repo
from prreview.persistence.audit import append_audit, verify_chain
from prreview.queue.inline import InlineControl, InlineEnqueuer
from prreview.queue.resources import close_resources, create_resources
from tests.scenarios import sqli_github, sqli_llm, sqli_sandbox

pytestmark = pytest.mark.integration


@pytest.fixture
async def stack(migrated_settings):
    gh = sqli_github()
    res = await create_resources(
        migrated_settings,
        github=FakeGitHubFactory(gh),
        llm_factory=sqli_llm,
        sandbox_factory=sqli_sandbox,
        extra={"osv": None},
    )
    enqueuer = InlineEnqueuer(res)
    control = InlineControl(res, enqueuer)
    app = create_app(migrated_settings, sessions=res.sessions, enqueuer=enqueuer, control=control, open_queue=False)
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")
    try:
        yield gh, res, enqueuer, control, client
    finally:
        await client.aclose()
        await close_resources(res)


async def _post(client: httpx.AsyncClient, event: str, payload: dict, *, secret: str = "test-secret") -> httpx.Response:
    body = json.dumps(payload).encode()
    return await client.post(
        "/webhooks/github",
        content=body,
        headers={
            "X-GitHub-Event": event,
            "X-GitHub-Delivery": str(uuid.uuid4()),
            "X-Hub-Signature-256": sign(secret, body),
            "Content-Type": "application/json",
        },
    )


async def test_audit_log_is_hash_chained_and_append_only(stack):
    _, res, *_ = stack
    async with res.sessions.begin() as session:
        for i in range(3):
            await append_audit(session, "test_event", {"i": i, "token": "ghp_abcdefghijklmnopqrstuvwxyz0123456789"})
    async with res.sessions() as session:
        report = await verify_chain(session)
        assert report.valid and report.entries >= 3
        stored = (
            await session.execute(text("SELECT payload::text FROM audit_log ORDER BY id DESC LIMIT 1"))
        ).scalar_one()
        assert "ghp_" not in stored
    for statement in ("UPDATE audit_log SET actor = 'x'", "DELETE FROM audit_log", "TRUNCATE audit_log"):
        with pytest.raises(DBAPIError, match="append-only"):
            async with res.sessions.begin() as session:
                await session.execute(text(statement))


async def test_webhook_signature_and_idempotency(stack):
    gh, res, enqueuer, control, client = stack
    payload = {"zen": "hi", "hook_id": 1}
    bad = await _post(client, "ping", payload, secret="wrong")
    assert bad.status_code == 401
    body = json.dumps(payload).encode()
    headers = {"X-GitHub-Event": "ping", "X-GitHub-Delivery": "dup-1", "X-Hub-Signature-256": sign("test-secret", body)}
    first = await client.post("/webhooks/github", content=body, headers=headers)
    second = await client.post("/webhooks/github", content=body, headers=headers)
    assert first.json()["status"] == "pong" and second.json()["status"] == "duplicate"
    health = await client.get("/healthz")
    assert health.status_code == 200 and health.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'self'" in health.headers["Content-Security-Policy"]


async def test_non_allowlisted_installation_is_not_admitted(stack):
    gh, res, enqueuer, control, client = stack
    gh.add_repo("mallory", "repo", repo_id=900, private=False)
    gh.add_pull_request("mallory", "repo", base_files={"a.py": "x = 1\n"}, head_files={"a.py": "x = 2\n"}, number=1)
    response = await _post(client, "pull_request", gh.webhook_payload("mallory", "repo", 1, installation_id=777))
    assert response.json()["status"] == "not admitted"
    assert enqueuer.results == []


async def test_full_flow_with_human_approval_via_check_run_button(stack):
    gh, res, enqueuer, control, client = stack
    response = await _post(client, "pull_request", gh.webhook_payload("acme", "shop", 7, installation_id=11))
    assert response.status_code == 202 and response.json()["status"] == "queued"
    result = enqueuer.results[-1]
    assert result is not None and result["status"] == "awaiting_approval"
    check_run_id = result["check_run_id"]
    assert gh.check_runs[check_run_id]["conclusion"] == "action_required" and gh.reviews == []

    async with res.sessions() as session:
        run = await repo.run_by_check_run(session, check_run_id)
        assert run is not None and run.status == "awaiting_approval" and run.interrupt_id
        run_id = run.id

    # A user without write access cannot approve.
    denied = {
        "action": "requested_action",
        "installation": {"id": 11},
        "repository": {"id": 42, "name": "shop", "owner": {"login": "acme"}},
        "check_run": {"id": check_run_id, "app": {"id": 4242}},
        "requested_action": {"identifier": "publish"},
        "sender": {"login": "random-user"},
    }
    await _post(client, "check_run", denied)
    assert control.outcomes[-1] == "forbidden" and gh.reviews == []

    approved = {**denied, "sender": {"login": "maintainer"}}
    await _post(client, "check_run", approved)
    assert control.outcomes[-1] == "resumed"
    assert len(gh.reviews) == 1 and gh.reviews[0]["event"] == "REQUEST_CHANGES"

    async with res.sessions() as session:
        run = await repo.get_run(session, run_id)
        assert run is not None and run.status == "completed" and run.review_id == gh.reviews[0]["id"]
        assert run.counts.get("critical") == 1 and run.input_tokens > 0
        findings = await repo.findings_for_run(session, run_id)
        assert [f.severity for f in findings] == ["critical"]
        events = (
            (await session.execute(text("SELECT event FROM audit_log WHERE run_id = :r ORDER BY id"), {"r": run_id}))
            .scalars()
            .all()
        )
        assert events[0] == "review_started" and "approval_received" in events and events[-1] == "review_published"
        assert (await verify_chain(session)).valid

    # Replaying the same approval does nothing (no pending interrupt any more).
    await _post(client, "check_run", approved)
    assert control.outcomes[-1] == "no pending approval" and len(gh.reviews) == 1

    page = await client.get(f"/runs/{run_id}")
    assert page.status_code == 200 and "SQL injection" in page.text
    stats = (await client.get("/api/stats")).json()
    assert stats["completed"] >= 1 and stats["findings_by_severity"].get("critical", 0) >= 1
    index = await client.get("/")
    assert index.status_code == 200 and "acme/shop" in index.text


async def test_slash_commands_pause_and_dismiss(stack):
    gh, res, enqueuer, control, client = stack

    def comment(body: str, author: str) -> dict:
        return {
            "action": "created",
            "installation": {"id": 11},
            "repository": {"id": 42, "name": "shop", "owner": {"login": "acme"}},
            "issue": {"number": 7, "pull_request": {"url": "x"}},
            "comment": {"body": body, "user": {"login": author, "type": "User"}},
        }

    await _post(client, "issue_comment", comment("/ai-review stop", "random-user"))
    assert control.outcomes[-1] == "forbidden"
    await _post(client, "issue_comment", comment("/ai-review stop", "maintainer"))
    assert control.outcomes[-1] == "stop"
    blocked = await _post(
        client, "pull_request", gh.webhook_payload("acme", "shop", 7, action="synchronize", installation_id=11)
    )
    assert blocked.json()["status"] == "not admitted"
    await _post(client, "issue_comment", comment("/ai-review start", "maintainer"))
    assert control.outcomes[-1] == "start"

    await _post(client, "issue_comment", comment("/ai-review dismiss abcdef0123456789abcd", "maintainer"))
    assert control.outcomes[-1] == "dismissed"
    item = await res.store.aget(("suppressions", "42"), "abcdef0123456789abcd")
    assert item is not None and item.value["by"] == "maintainer"
    assert any("suppressed" in c["body"] for c in gh.comments)


async def test_stop_before_the_first_review_pauses_the_repository(stack):
    _gh, res, _enqueuer, control, client = stack
    payload = {
        "action": "created",
        "installation": {"id": 77},
        "repository": {"id": 4242, "name": "shop", "owner": {"login": "acme"}},
        "issue": {"number": 1, "pull_request": {"url": "x"}},
        "comment": {"body": "/ai-review stop", "user": {"login": "maintainer", "type": "User"}},
    }
    await _post(client, "issue_comment", payload)
    assert control.outcomes[-1] == "stop"
    async with res.sessions() as session:
        assert await repo.is_repo_paused(session, 4242)


async def test_failed_dispatch_releases_the_delivery_for_redelivery(stack):
    gh, res, enqueuer, control, client = stack
    payload = gh.webhook_payload("acme", "shop", 7, installation_id=11)
    body = json.dumps(payload).encode()
    headers = {
        "X-GitHub-Event": "pull_request",
        "X-GitHub-Delivery": "redeliver-1",
        "X-Hub-Signature-256": sign("test-secret", body),
    }
    original = enqueuer.review

    async def broken(**_: object) -> bool:
        raise RuntimeError("queue unavailable")

    enqueuer.review = broken  # type: ignore[method-assign]
    with pytest.raises(RuntimeError):
        await client.post("/webhooks/github", content=body, headers=headers)
    enqueuer.review = original  # type: ignore[method-assign]
    retry = await client.post("/webhooks/github", content=body, headers=headers)
    assert retry.json()["status"] == "queued"


async def test_concurrent_admissions_respect_the_daily_quota(stack, migrated_settings):
    import asyncio

    from prreview.queue.admission import admit_review

    _, res, *_ = stack
    async with res.sessions.begin() as session:
        await repo.upsert_installation(session, 555, "acme", "Organization", allowlisted=True, daily_quota=2)

    async def admit(i: int) -> bool:
        async with res.sessions.begin() as session:
            admission = await admit_review(
                session,
                migrated_settings,
                installation_id=555,
                account_login="acme",
                repo_id=9000,
                repo_full_name="acme/quota",
                number=i,
                head_sha="h",
                private=True,
                trigger="test",
            )
        return admission.admitted

    results = await asyncio.gather(*(admit(i) for i in range(6)))
    assert sum(results) == 2
