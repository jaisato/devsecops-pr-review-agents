"""Regression tests for the app-layer review findings against a real PostgreSQL: job accounting and checkpoint
purge on failure, approval expiry, enqueue failures, repository privatisation, lost queue jobs, data retention
and external anchors for the audit chain."""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager, suppress
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import select, text

from prreview import cli
from prreview.api.app import create_app
from prreview.config import Settings
from prreview.domain.models import Finding, FindingSource, Location, PullRequestRef, Severity
from prreview.github.fake import FakeGitHub, FakeGitHubFactory
from prreview.github.webhook_security import sign
from prreview.llm.client import ScriptedLLM
from prreview.observability.langfuse import TraceHandle, Tracing
from prreview.persistence import repository as repo
from prreview.persistence.audit import append_audit, canonical, chain_hash
from prreview.persistence.db import make_engine, make_session_factory
from prreview.persistence.migrate import migrate_all
from prreview.persistence.models import (
    AuditLog,
    FindingRecord,
    Installation,
    Repository,
    ReviewRun,
    WebhookDelivery,
    utcnow,
)
from prreview.queue import maintenance
from prreview.queue.app import build_app
from prreview.queue.inline import InlineControl, InlineEnqueuer
from prreview.queue.resources import Resources, close_resources, create_resources
from prreview.sandbox.fake import FakeSandbox
from tests.scenarios import BASE, HEAD, sqli_github, sqli_llm, sqli_sandbox
from tests.unit.fakes_app import RecordingCheckpointer

pytestmark = pytest.mark.integration


# ---------------------------------------------------------------- fixtures
async def _create_database(pg_url: str) -> str:
    import psycopg

    name = f"prreview_{uuid.uuid4().hex[:12]}"
    async with await psycopg.AsyncConnection.connect(pg_url, autocommit=True) as conn:
        await conn.execute(f'CREATE DATABASE "{name}"')  # name is generated above, never user input
    return pg_url.rsplit("/", 1)[0] + "/" + name


@pytest.fixture
def fresh_settings(pg_url: str, migrated_settings: Settings) -> Settings:
    """An isolated, fully migrated database for tests that rewrite history or purge everything old."""
    settings = migrated_settings.model_copy(update={"database_url": asyncio.run(_create_database(pg_url))})
    asyncio.run(migrate_all(settings))
    return settings


class RecordingTracing(Tracing):
    def __init__(self, settings: Settings) -> None:
        super().__init__(settings)
        self.seen: list[PullRequestRef] = []

    @contextmanager
    def review(self, run_id: str, pr: PullRequestRef, *, phase: str = "review") -> Iterator[TraceHandle]:
        self.seen.append(pr)
        with super().review(run_id, pr, phase=phase) as handle:
            yield handle


class PricedScriptedLLM(ScriptedLLM):
    """Bills 0.01 USD per call so budget accounting is observable."""

    async def structured(self, **kwargs: Any) -> Any:
        result = await super().structured(**kwargs)
        self.meter.calls[-1][1].cost_usd = 0.01
        return result


@asynccontextmanager
async def make_stack(settings: Settings, gh: FakeGitHub, **overrides: Any) -> AsyncIterator[Any]:
    """Webhook -> admission -> inline jobs on the shared database. Tests use their own installation ids (all owned
    by the allow-listed "acme") so they do not eat the daily quota of the walking-skeleton installation."""
    res: Resources = await create_resources(
        settings,
        github=FakeGitHubFactory(gh),
        **{"llm_factory": sqli_llm, "sandbox_factory": sqli_sandbox, "extra": {"osv": None}, **overrides},
    )
    res.tracing = RecordingTracing(settings)
    enqueuer = InlineEnqueuer(res)
    control = InlineControl(res, enqueuer)
    app = create_app(settings, sessions=res.sessions, enqueuer=enqueuer, control=control, open_queue=False)
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")
    try:
        yield res, enqueuer, control, client
    finally:
        await client.aclose()
        await close_resources(res)


async def _post(client: httpx.AsyncClient, event: str, payload: dict[str, Any]) -> httpx.Response:
    body = json.dumps(payload).encode()
    headers = {
        "X-GitHub-Event": event,
        "X-GitHub-Delivery": str(uuid.uuid4()),
        "X-Hub-Signature-256": sign("test-secret", body),
    }
    return await client.post("/webhooks/github", content=body, headers=headers)


async def _audit_events(res: Resources, run_id: str) -> list[str]:
    async with res.sessions() as session:
        rows = await session.execute(text("SELECT event FROM audit_log WHERE run_id = :r ORDER BY id"), {"r": run_id})
        return list(rows.scalars().all())


# ---------------------------------------------------------------- ap6 / gr7: failed runs are billed and purged
async def test_failed_review_bills_llm_usage_and_purges_checkpoints(migrated_settings):
    def exploding_sandbox() -> FakeSandbox:
        sandbox = sqli_sandbox()

        def explode(*_: Any) -> Any:
            raise RuntimeError("sandbox runner crashed")

        sandbox.test_runner = explode
        return sandbox

    def priced_llm() -> ScriptedLLM:
        return PricedScriptedLLM(sqli_llm().responses)

    gh = sqli_github(repo_id=4201, name="billing")
    async with make_stack(migrated_settings, gh, llm_factory=priced_llm, sandbox_factory=exploding_sandbox) as stack:
        res, enqueuer, *_ = stack
        async with res.sessions() as session:
            spent_before = await repo.monthly_cost(session)
        with pytest.raises(RuntimeError, match="sandbox runner crashed"):
            await enqueuer.review(
                installation_id=2101,
                repo_id=4201,
                owner="acme",
                repo_name="billing",
                number=7,
                head_sha="",
                private=False,
            )
        async with res.sessions() as session:
            run = (await session.scalars(select(ReviewRun).where(ReviewRun.repo_id == 4201))).one()
            spent_after = await repo.monthly_cost(session)
        assert run.status == "failed" and run.error and "sandbox runner crashed" in run.error
        # diff triage, security review and test generation were paid for before the crash
        calls = len(run.usage)
        assert calls >= 3 and {u["task"] for u in run.usage} >= {"diff_triage", "security_review", "test_generation"}
        assert run.cost_usd == pytest.approx(0.01 * calls) and run.input_tokens == 1000 * calls
        assert spent_after - spent_before == pytest.approx(run.cost_usd)
        assert await res.graph.checkpointer.aget_tuple({"configurable": {"thread_id": run.id}}) is None
        assert "review_failed" in await _audit_events(res, run.id)


# ---------------------------------------------------------------- ap6: stale approvals expire
async def test_stale_approval_expires_closes_its_check_run_and_purges_checkpoints(migrated_settings):
    gh = sqli_github(repo_id=4202, name="stale")
    gh.repos["acme/stale"].permissions["maintainer"] = "maintain"
    async with make_stack(migrated_settings, gh) as (res, enqueuer, control, client):
        await _post(client, "pull_request", gh.webhook_payload("acme", "stale", 7, installation_id=2102))
        result = enqueuer.results[-1]
        assert result is not None and result["status"] == "awaiting_approval"
        check_run_id = result["check_run_id"]
        async with res.sessions.begin() as session:
            run = await repo.run_by_check_run(session, check_run_id)
            assert run is not None and run.status == "awaiting_approval"
            run_id = run.id
            await session.execute(
                text("UPDATE review_runs SET updated_at = now() - interval '15 days' WHERE id = :id"), {"id": run_id}
            )
        assert await res.graph.checkpointer.aget_tuple({"configurable": {"thread_id": run_id}}) is not None

        expired = await maintenance.expire_stale_approvals(
            res.settings, res.sessions, res.github, res.graph.checkpointer
        )
        assert expired >= 1
        async with res.sessions() as session:
            run = await repo.get_run(session, run_id)
        assert run is not None and run.status == "expired" and run.completed_at is not None
        check = gh.check_runs[check_run_id]
        assert check["output"]["title"] == "Approval request expired" and check["actions"] == []
        assert await res.graph.checkpointer.aget_tuple({"configurable": {"thread_id": run_id}}) is None
        assert "approval_expired" in await _audit_events(res, run_id)

        approve = {
            "action": "requested_action",
            "installation": {"id": 2102},
            "repository": {"id": 4202, "name": "stale", "owner": {"login": "acme"}},
            "check_run": {"id": check_run_id, "app": {"id": 4242}},
            "requested_action": {"identifier": "publish"},
            "sender": {"login": "maintainer"},
        }
        await _post(client, "check_run", approve)
        assert control.outcomes[-1] == "no pending approval" and gh.reviews == []


# ---------------------------------------------------------------- ap10: first-phase trace visibility
async def test_first_phase_trace_follows_the_repository_visibility(migrated_settings):
    gh = sqli_github(repo_id=4203, name="public-shop")
    gh.add_repo("acme", "vault", repo_id=4204, private=True)
    gh.add_pull_request("acme", "vault", base_files=BASE, head_files=HEAD, number=7, title="Speed up user lookup")
    async with make_stack(migrated_settings, gh) as (res, enqueuer, control, client):
        await _post(client, "pull_request", gh.webhook_payload("acme", "public-shop", 7, installation_id=2103))
        await _post(client, "pull_request", gh.webhook_payload("acme", "vault", 7, installation_id=2103))
        assert [r is not None and r["status"] for r in enqueuer.results] == ["awaiting_approval"] * 2
        # The seed of the first phase decides whether Langfuse publishes the trace.
        assert [(pr.repo, pr.private) for pr in res.tracing.seen] == [("public-shop", False), ("vault", True)]


# ---------------------------------------------------------------- ap8: enqueue failures do not leak runs
async def test_enqueue_failure_closes_the_run_and_frees_its_quota_slot(migrated_settings, monkeypatch):
    from prreview.queue import tasks
    from prreview.queue.admission import ProcrastinateEnqueuer

    deferred: list[dict[str, Any]] = []

    class Task:
        def __init__(self, fail: bool) -> None:
            self.fail = fail

        def configure(self, **_: Any) -> Task:
            return self

        async def defer_async(self, **kwargs: Any) -> int:
            if self.fail:
                raise ConnectionError("queue database unavailable")
            deferred.append(kwargs)
            return 1

    engine = make_engine(migrated_settings)
    sessions = make_session_factory(engine)
    try:
        async with sessions.begin() as session:
            await repo.upsert_installation(session, 8080, "quota-org", "Organization", allowlisted=True, daily_quota=1)
        enqueuer = ProcrastinateEnqueuer(sessions, migrated_settings)
        review = {
            "installation_id": 8080,
            "repo_id": 8081,
            "owner": "quota-org",
            "repo_name": "app",
            "number": 1,
            "head_sha": "abc",
            "private": False,
        }
        monkeypatch.setattr(tasks, "review_pull_request", Task(fail=True))
        with pytest.raises(ConnectionError):
            await enqueuer.review(**review)
        async with sessions() as session:
            (failed,) = (await session.scalars(select(ReviewRun).where(ReviewRun.installation_id == 8080))).all()
            assert failed.status == "skipped" and failed.skip_reason == "enqueue failed"
            assert failed.error and "ConnectionError" in failed.error and failed.completed_at is not None
            assert await repo.runs_today(session, 8080) == 0

        # GitHub redelivers the webhook: the quota slot is still free and the job carries the visibility.
        monkeypatch.setattr(tasks, "review_pull_request", Task(fail=False))
        assert await enqueuer.review(**review) is True
        assert deferred[0]["private"] is False
    finally:
        await engine.dispose()


# ---------------------------------------------------------------- ap11: repositories made private
async def test_privatized_repository_disappears_from_the_dashboard(migrated_settings):
    gh = sqli_github(repo_id=4205, name="going-private")
    async with make_stack(migrated_settings, gh) as (res, enqueuer, control, client):
        async with res.sessions.begin() as session:
            await repo.upsert_installation(session, 2104, "acme", "Organization", allowlisted=True, daily_quota=20)
            await repo.upsert_repository(session, 4205, 2104, "acme/going-private", False)
            for i, trace in enumerate(("trace-a", "trace-b")):
                await repo.create_run(
                    session,
                    id=f"run_priv_{i}_{uuid.uuid4().hex[:6]}",
                    installation_id=2104,
                    repo_id=4205,
                    repo_full_name="acme/going-private",
                    pr_number=i + 1,
                    public=True,
                    status="completed",
                    trace_id=trace,
                )
        index = await client.get("/")
        assert "acme/going-private" in index.text

        payload = {
            "action": "privatized",
            "installation": {"id": 2104},
            "repository": {"id": 4205, "name": "going-private", "full_name": "acme/going-private", "private": True},
        }
        resp = await _post(client, "repository", payload)
        assert resp.json()["status"] == "privatized"
        async with res.sessions() as session:
            runs = (await session.scalars(select(ReviewRun).where(ReviewRun.repo_id == 4205))).all()
            repository = await session.get(Repository, 4205)
            entry = (
                await session.scalars(
                    select(AuditLog).where(AuditLog.event == "repository_privatized").order_by(AuditLog.id.desc())
                )
            ).first()
        assert runs and not any(r.public for r in runs) and repository is not None and repository.private
        assert entry is not None and sorted(entry.payload["public_trace_ids"]) == ["trace-a", "trace-b"]
        index = await client.get("/")
        assert "acme/going-private" not in index.text
        detail = await client.get(f"/runs/{runs[0].id}")
        assert "private repository" in detail.text


# ---------------------------------------------------------------- ap4: lost workers and shutdowns
async def test_stalled_review_job_is_failed_and_its_lock_released(fresh_settings):
    from procrastinate.jobs import Status

    gh = sqli_github()
    check_run_id = await gh.create_check_run("acme", "shop", {"name": "review", "status": "in_progress"})
    engine = make_engine(fresh_settings)
    sessions = make_session_factory(engine)
    queue_app = build_app(fresh_settings)
    lock = "review-42-7"
    job_args = {"installation_id": 11, "repo_id": 42, "owner": "acme", "repo_name": "shop", "number": 7}
    try:
        async with sessions.begin() as session:
            await repo.create_run(
                session,
                id="run_lost",
                installation_id=11,
                repo_id=42,
                repo_full_name="acme/shop",
                pr_number=7,
                status="running",
                check_run_id=check_run_id,
            )
        async with queue_app.open_async():
            jobs = queue_app.job_manager

            def deferrer() -> Any:
                return queue_app.configure_task("review_pull_request", queue="reviews", lock=lock, queueing_lock=lock)

            first = await deferrer().defer_async(run_id="run_lost", head_sha="a", **job_args)
            dead_worker = await jobs.register_worker()
            running = await jobs.fetch_job(queues=["reviews"], worker_id=dead_worker)
            assert running is not None and running.id == first
            second = await deferrer().defer_async(run_id="run_next", head_sha="b", **job_args)
            assert await jobs.fetch_job(queues=["reviews"], worker_id=dead_worker) is None  # blocked by the lock

            # SIGKILL/OOM: the worker stops sending heartbeats and never finishes the job.
            async with sessions.begin() as session:
                await session.execute(
                    text("UPDATE procrastinate_workers SET last_heartbeat = now() - interval '1 hour' WHERE id = :id"),
                    {"id": dead_worker},
                )
            checkpointer = RecordingCheckpointer()
            outcome = await maintenance.recover_stalled_jobs(
                fresh_settings.model_copy(update={"stalled_job_after_s": 60}),
                sessions,
                FakeGitHubFactory(gh),
                checkpointer,
                jobs,
            )
            assert outcome == {"stalled": 1, "recovered": 1, "runs_failed": 1}
            assert await jobs.get_job_status_async(first) == Status.FAILED
            live_worker = await jobs.register_worker()
            nxt = await jobs.fetch_job(queues=["reviews"], worker_id=live_worker)
            assert nxt is not None and nxt.id == second
        async with sessions() as session:
            run = await repo.get_run(session, "run_lost")
        assert run is not None and run.status == "failed" and run.error and run.error.startswith("worker lost")
        assert gh.check_runs[check_run_id]["output"]["title"] == "Review interrupted"
        assert checkpointer.deleted == ["run_lost"]
    finally:
        await engine.dispose()


async def test_worker_shutdown_aborts_running_jobs_so_their_lock_is_released(fresh_settings):
    """Contract the worker relies on: with a graceful timeout, a running job is cancelled (our handlers then fail the
    run and close its check run) and finishes as ``aborted`` instead of staying ``doing`` with its lock."""
    import procrastinate
    from procrastinate.jobs import Status

    queue_app = procrastinate.App(connector=procrastinate.PsycopgConnector(conninfo=fresh_settings.database_url))
    started = asyncio.Event()
    cancelled = asyncio.Event()

    @queue_app.task(name="slow_review", queue="reviews", retry=False)
    async def slow_review() -> None:
        started.set()
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            cancelled.set()
            raise

    async with queue_app.open_async():
        first = await slow_review.configure(lock="review-1-1").defer_async()
        second = await slow_review.configure(lock="review-1-1").defer_async()
        worker = asyncio.create_task(
            queue_app.run_worker_async(
                queues=["reviews"],
                concurrency=1,
                install_signal_handlers=False,
                listen_notify=False,
                fetch_job_polling_interval=0.1,
                shutdown_graceful_timeout=0.5,
            )
        )
        await asyncio.wait_for(started.wait(), timeout=20)
        worker.cancel()  # SIGTERM equivalent: graceful stop, then abort after the timeout
        with suppress(asyncio.CancelledError):
            await asyncio.wait_for(worker, timeout=20)
        assert cancelled.is_set()
        assert await queue_app.job_manager.get_job_status_async(first) == Status.ABORTED
        worker_id = await queue_app.job_manager.register_worker()
        nxt = await queue_app.job_manager.fetch_job(queues=["reviews"], worker_id=worker_id)
        assert nxt is not None and nxt.id == second


# ---------------------------------------------------------------- in11: retention purge
async def _seed_retention(settings: Settings) -> dict[str, Any]:
    from langgraph.checkpoint.base import empty_checkpoint
    from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
    from procrastinate.jobs import Status

    engine = make_engine(settings)
    sessions = make_session_factory(engine)
    ids = {"old": "run_old", "new": "run_new", "done": "run_done", "waiting": "run_waiting"}
    finding = Finding(
        id="f1",
        source=FindingSource.SAST,
        tool="bandit",
        title="SQL injection",
        description="d",
        severity=Severity.HIGH,
        confidence=0.9,
        location=Location(path="app/db.py", start_line=6),
        fingerprint="f" * 20,
    )
    async with sessions.begin() as session:
        await repo.upsert_installation(session, 501, "active-org", "Organization", allowlisted=True, daily_quota=5)
        await repo.upsert_installation(session, 502, "gone-user", "User", allowlisted=True, daily_quota=5)
        await repo.upsert_installation(session, 503, "recently-gone", "User", allowlisted=True, daily_quota=5)
        await repo.upsert_repository(session, 9502, 502, "gone-user/app", True)
        for key, status in (
            ("old", "completed"),
            ("new", "completed"),
            ("done", "failed"),
            ("waiting", "awaiting_approval"),
        ):
            await repo.create_run(
                session,
                id=ids[key],
                installation_id=501,
                repo_id=9501,
                repo_full_name="active-org/app",
                pr_number=1,
                status=status,
            )
        await repo.replace_findings(session, ids["old"], [finding, finding.model_copy(update={"id": "f2"})])
        await repo.replace_findings(session, ids["new"], [finding])
        await repo.record_delivery(session, "delivery-old", "pull_request", "opened")
        await repo.record_delivery(session, "delivery-new", "pull_request", "opened")
        await append_audit(session, "retention_test", {"n": 1})
    async with sessions.begin() as session:
        for statement in (
            "UPDATE review_runs SET created_at = now() - interval '400 days' WHERE id = 'run_old'",
            "UPDATE webhook_deliveries SET received_at = now() - interval '40 days' WHERE delivery_id = 'delivery-old'",
            "UPDATE installations SET deleted_at = now() - interval '40 days' WHERE id = 502",
            "UPDATE installations SET deleted_at = now() - interval '5 days' WHERE id = 503",
        ):
            await session.execute(text(statement))
    async with AsyncPostgresSaver.from_conn_string(settings.database_url) as saver:
        for key in ("old", "done", "waiting"):
            config = {"configurable": {"thread_id": ids[key], "checkpoint_ns": ""}}
            await saver.aput(config, empty_checkpoint(), {"source": "input", "step": -1}, {})  # type: ignore[arg-type]
    queue_app = build_app(settings)
    async with queue_app.open_async():
        jobs = queue_app.job_manager
        worker = await jobs.register_worker()
        finished = []
        for comment in ("old comment by alice", "recent comment by bob"):
            job_id = await queue_app.configure_task("pr_command", queue="control").defer_async(body=comment)
            await jobs.fetch_job(queues=["control"], worker_id=worker)
            await jobs.finish_job_by_id_async(job_id, Status.SUCCEEDED, delete_job=False)
            finished.append(job_id)
    async with sessions.begin() as session:
        await session.execute(
            text("UPDATE procrastinate_events SET at = now() - interval '40 days' WHERE job_id = :id"),
            {"id": finished[0]},
        )
    await engine.dispose()
    return {"runs": ids, "jobs": finished}


async def _retention_state(settings: Settings, seeded: dict[str, Any]) -> dict[str, Any]:
    from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver

    engine = make_engine(settings)
    sessions = make_session_factory(engine)
    async with sessions() as session:
        state = {
            "runs": sorted((await session.scalars(select(ReviewRun.id))).all()),
            "findings": sorted((await session.scalars(select(FindingRecord.run_id))).all()),
            "deliveries": sorted((await session.scalars(select(WebhookDelivery.delivery_id))).all()),
            "installations": sorted((await session.scalars(select(Installation.id))).all()),
            "repositories": sorted((await session.scalars(select(Repository.id))).all()),
            "jobs": sorted(
                (await session.execute(text("SELECT id FROM procrastinate_jobs WHERE task_name = 'pr_command'")))
                .scalars()
                .all()
            ),
        }
    await engine.dispose()
    async with AsyncPostgresSaver.from_conn_string(settings.database_url) as saver:
        state["checkpoints"] = sorted(
            [
                run_id
                for run_id in seeded["runs"].values()
                if await saver.aget_tuple({"configurable": {"thread_id": run_id}}) is not None
            ]
        )
    return state


def test_retention_purge_deletes_personal_data_past_its_retention(fresh_settings, monkeypatch, capsys):
    seeded = asyncio.run(_seed_retention(fresh_settings))
    before = asyncio.run(_retention_state(fresh_settings, seeded))
    monkeypatch.setattr(cli, "get_settings", lambda: fresh_settings)

    assert cli.main(["purge", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out) == {
        "dry_run": True,
        "findings": 2,
        "runs": 1,
        "webhook_deliveries": 1,
        "uninstalled_installations": 1,
        "audit_entries_due_for_archival": 0,
        "checkpoint_threads": 2,
        "queue_jobs": 1,
    }
    assert asyncio.run(_retention_state(fresh_settings, seeded)) == before

    assert cli.main(["purge"]) == 0
    assert json.loads(capsys.readouterr().out)["dry_run"] is False
    after = asyncio.run(_retention_state(fresh_settings, seeded))
    assert after["runs"] == ["run_done", "run_new", "run_waiting"]
    assert after["findings"] == ["run_new"]
    assert after["deliveries"] == ["delivery-new"]
    assert after["installations"] == [501, 503] and after["repositories"] == []
    assert after["checkpoints"] == ["run_waiting"]  # paused runs keep their checkpoint until they expire
    assert after["jobs"] == [seeded["jobs"][1]]


# ---------------------------------------------------------------- ap7: external anchors for the audit chain
async def _append(settings: Settings, count: int) -> None:
    engine = make_engine(settings)
    async with make_session_factory(engine).begin() as session:
        for i in range(count):
            await append_audit(session, "anchored_event", {"i": i})
    await engine.dispose()


async def _as_owner(settings: Settings, statement: str, **params: Any) -> None:
    """What a role owning ``audit_log`` (or a superuser) can do despite the append-only triggers."""
    engine = make_engine(settings)
    async with make_session_factory(engine).begin() as session:
        await session.execute(text("ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update_delete"))
        await session.execute(text(statement), params)
        await session.execute(text("ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_update_delete"))
    await engine.dispose()


async def _rewrite_chain(settings: Settings, entry_id: int) -> None:
    """Edit one entry and recompute every later hash so the chain stays internally consistent."""
    engine = make_engine(settings)
    async with make_session_factory(engine).begin() as session:
        await session.execute(text("ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update_delete"))
        rows = (await session.scalars(select(AuditLog).order_by(AuditLog.id))).all()
        prev = None
        for row in rows:
            if row.id == entry_id:
                row.payload = {"rewritten": True}
            if prev is not None and row.id >= entry_id:
                row.prev_hash = prev
            if row.id >= entry_id:
                row.hash = chain_hash(row.prev_hash, canonical(row.ts, row.run_id, row.actor, row.event, row.payload))
            prev = row.hash
            await session.flush()
        await session.execute(text("ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_update_delete"))
    await engine.dispose()


def _verify(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, dict[str, Any]]:
    code = cli.main(["audit-verify", *args])
    return code, json.loads(capsys.readouterr().out)


def _anchor(capsys: pytest.CaptureFixture[str], path: Path, *args: str) -> dict[str, Any]:
    assert cli.main(["audit-anchor", "--output", str(path), *args]) == 0
    capsys.readouterr()
    return json.loads(path.read_text())


def test_audit_anchors_detect_truncation_rewrites_and_survive_archival(fresh_settings, monkeypatch, capsys, tmp_path):
    settings = fresh_settings.model_copy(update={"audit_anchor_key": SecretStr("k" * 32)})
    monkeypatch.setattr(cli, "get_settings", lambda: settings)
    asyncio.run(_append(settings, 5))
    first = _anchor(capsys, tmp_path / "first.json")
    assert first["entries"] == 5 and first["signature"]
    asyncio.run(_append(settings, 2))
    assert _verify(capsys, "--anchor", str(tmp_path / "first.json"))[0] == 0

    # 1) Someone with owner rights deletes the newest entries: the remaining chain is still consistent.
    asyncio.run(_as_owner(settings, "DELETE FROM audit_log WHERE id >= :id", id=first["id"]))
    assert _verify(capsys)[0] == 0
    code, report = _verify(capsys, "--anchor", str(tmp_path / "first.json"))
    assert code == 2 and report["anchors"] == [
        {"id": first["id"], "result": f"anchored entry {first['id']} is missing"}
    ]

    # 2) ...or rewrites an old entry and recomputes every later hash.
    asyncio.run(_append(settings, 3))
    second = _anchor(capsys, tmp_path / "second.json")
    asyncio.run(_rewrite_chain(settings, entry_id=2))
    assert _verify(capsys)[0] == 0
    code, report = _verify(capsys, "--anchor", str(tmp_path / "second.json"))
    assert code == 2 and report["anchors"][0]["result"].endswith("has a different hash")

    # 3) A forged anchor does not match its HMAC.
    forged = tmp_path / "forged.json"
    forged.write_text(json.dumps({**second, "entries": second["entries"] - 1}))
    code, report = _verify(capsys, "--anchor", str(forged))
    assert code == 2 and report["anchors"][0]["result"] == "anchor signature mismatch"

    # 4) Archival after the retention period: export, anchor the boundary, delete as owner, verify from the boundary.
    head = _anchor(capsys, tmp_path / "head.json")
    boundary = _anchor(capsys, tmp_path / "boundary.json", "--id", "3")
    assert boundary["id"] == 3 and boundary["entries"] == 3
    asyncio.run(_as_owner(settings, "DELETE FROM audit_log WHERE id <= 3"))
    code, report = _verify(capsys)
    assert code == 2 and "does not start at genesis" in report["reason"]
    code, report = _verify(
        capsys, "--from-anchor", str(tmp_path / "boundary.json"), "--anchor", str(tmp_path / "head.json")
    )
    assert code == 0 and report["entries"] == head["entries"] and report["anchors"][0]["result"] == "ok"


async def test_audit_entries_older_than_the_retention_are_reported_not_deleted(migrated_settings):
    engine = make_engine(migrated_settings)
    try:
        async with make_session_factory(engine).begin() as session:
            await append_audit(session, "retention_probe", {})
        async with make_session_factory(engine)() as session:
            assert await repo.count_audit_entries_before(session, utcnow() + timedelta(days=1)) >= 1
            assert await repo.count_audit_entries_before(session, utcnow() - timedelta(days=3650)) == 0
    finally:
        await engine.dispose()
