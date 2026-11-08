"""Regression tests for the app-layer review findings: webhook hardening, tracing and error-tracking redaction,
secure settings, job accounting on failure, maintenance sweeps and the streaming archive download."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import logging
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from pydantic import SecretStr, ValidationError
from sentry_sdk.transport import Transport

from prreview import cli
from prreview.api import webhooks
from prreview.api.app import create_app
from prreview.config import GUARDED_SECRETS, InsecureConfigurationError, Settings
from prreview.domain.models import ChangedFile, FileStatus, PullRequestRef
from prreview.github.fake import FakeGitHub, FakeGitHubFactory
from prreview.github.webhook_security import sign, verify_signature
from prreview.graph.context import MemoryRecorder, ReviewContext
from prreview.llm.client import CostMeter, ScriptedLLM, Usage
from prreview.observability.langfuse import TraceHandle, mask
from prreview.persistence import repository as repo
from prreview.persistence.audit import AuditAnchor, ChainReport, anchor_signature_problem, make_anchor
from prreview.persistence.models import ReviewRun
from prreview.queue import handlers, maintenance
from tests.unit.fakes_app import FakeSessions, RecordingCheckpointer

TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
AWS_KEY = "AKIA" + "QWERTYUIOPASDFGH"


# ---------------------------------------------------------------- shared fakes
class RecordingTracing:
    def __init__(self) -> None:
        self.seen: list[PullRequestRef] = []

    @contextmanager
    def review(self, run_id: str, pr: PullRequestRef, *, phase: str = "review") -> Iterator[TraceHandle]:
        self.seen.append(pr)
        yield TraceHandle()


class StubGraph:
    """Just enough of a compiled graph for ``run_review``/``resume_review``."""

    def __init__(self, *, result: dict[str, Any] | None = None, exc: BaseException | None = None) -> None:
        self.result = result or {"status": "completed"}
        self.exc = exc
        self.checkpointer = RecordingCheckpointer()
        self.interrupts: list[str] = []
        self.meter: CostMeter | None = None

    async def ainvoke(self, *_: Any, **__: Any) -> dict[str, Any]:
        if self.meter is not None:  # two attempts of one task: the state would only keep the last one
            for _attempt in range(2):
                self.meter.record(
                    "security_review", Usage(model="m", input_tokens=900, output_tokens=90, cost_usd=0.02)
                )
        if self.exc is not None:
            raise self.exc
        return self.result

    async def aget_state(self, _config: Any) -> Any:
        return SimpleNamespace(values={"check_run_id": 77}, interrupts=[SimpleNamespace(id=i) for i in self.interrupts])


class FakeResources:
    def __init__(self, settings: Settings, graph: StubGraph) -> None:
        self.settings = settings
        self.sessions = FakeSessions()
        self.graph = graph
        self.tracing = RecordingTracing()
        self.gh = FakeGitHub()
        self.gh.add_repo("acme", "shop", repo_id=42, private=False)
        self.github = FakeGitHubFactory(self.gh)
        self.recorder = MemoryRecorder()
        self.llm = ScriptedLLM()
        graph.meter = self.llm.meter

    async def context(self, installation_id: int) -> ReviewContext:
        return ReviewContext(settings=self.settings, github=self.gh, llm=self.llm, recorder=self.recorder)


@pytest.fixture
def usage_calls(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    async def add_run_usage(_session: Any, run_id: str, **fields: Any) -> None:
        calls.append({"run_id": run_id, **fields})

    monkeypatch.setattr(repo, "add_run_usage", add_run_usage)
    return calls


def _review_kwargs(**extra: Any) -> dict[str, Any]:
    return {
        "run_id": "run_1",
        "installation_id": 1,
        "repo_id": 42,
        "owner": "acme",
        "repo_name": "shop",
        "number": 7,
        "head_sha": "abc",
        **extra,
    }


# ---------------------------------------------------------------- ap2: Langfuse masking
def test_langfuse_mask_redacts_secrets_inside_models_dataclasses_and_objects():
    from langchain_core.messages import HumanMessage
    from langgraph.types import Send

    changed = ChangedFile(
        path="app/settings.py", status=FileStatus.ADDED, patch=f"+GITHUB_TOKEN = '{TOKEN}'\n+aws = '{AWS_KEY}'"
    )

    @dataclasses.dataclass
    class Scratch:
        note: str
        tags: set[str]

    class Opaque:
        def __str__(self) -> str:
            return f"opaque {TOKEN}"

    payload = {
        "changed_files": [changed],
        "scratch": Scratch(note=f"key {AWS_KEY}", tags={TOKEN}),
        "messages": [HumanMessage(content=f"review this: {TOKEN}")],
        "send": Send("security_review", {"files": [{"patch": f"+t = '{TOKEN}'"}]}),
        "opaque": Opaque(),
        "secret": SecretStr("hunter2-very-secret"),
        "raw": TOKEN.encode(),
        "schema": ChangedFile,
        "nested": (1, 2.5, None, True, FileStatus.ADDED),
    }
    masked = mask(data=payload)
    dumped = json.dumps(masked)  # plain JSON: nothing is left for Langfuse to serialise after masking
    assert TOKEN not in dumped and AWS_KEY not in dumped and "hunter2" not in dumped
    assert masked["changed_files"][0]["path"] == "app/settings.py"
    assert masked["changed_files"][0]["patch"].count("[REDACTED") == 2
    assert masked["send"]["node"] == "security_review" and masked["nested"] == [1, 2.5, None, True, "added"]
    assert mask(data=changed)["patch"].count("[REDACTED") == 2
    cyclic: dict[str, Any] = {"token": TOKEN}
    cyclic["self"] = cyclic
    assert TOKEN not in json.dumps(mask(data=cyclic))


# ---------------------------------------------------------------- ap3: GlitchTip scrubbing
class CapturingTransport(Transport):
    """Keeps the events the SDK would send to GlitchTip."""

    def __init__(self) -> None:
        super().__init__()
        self.events: list[dict[str, Any]] = []

    def capture_envelope(self, envelope: Any) -> None:
        event = envelope.get_event()
        if event is not None:
            self.events.append(event)


@pytest.fixture
def sentry_events(settings: Settings) -> Iterator[list[dict[str, Any]]]:
    import sentry_sdk
    from sentry_sdk.integrations.logging import LoggingIntegration

    from prreview.observability.errors import init_error_tracking

    capture = CapturingTransport()
    configured = settings.model_copy(update={"sentry_dsn": SecretStr("https://public@glitchtip.example.com/1")})
    assert init_error_tracking(
        configured,
        "test",
        transport=capture,
        default_integrations=False,
        auto_enabling_integrations=False,
        integrations=[LoggingIntegration(level=None, event_level=logging.ERROR)],
    )
    try:
        options = sentry_sdk.get_client().options
        assert options["include_local_variables"] is False and options["max_request_body_size"] == "never"
        assert not options["send_default_pii"]
        yield capture.events
    finally:
        sentry_sdk.get_client().close()
        sentry_sdk.get_global_scope().set_client(None)


def test_glitchtip_events_carry_no_frame_locals_payloads_or_job_arguments(sentry_events):
    import sentry_sdk

    def dispatch(payload: dict[str, Any]) -> None:
        body = json.dumps(payload)  # a local holding the raw webhook payload
        raise RuntimeError(f"dispatch failed ({len(body)} bytes) with {TOKEN}")

    try:
        dispatch({"patch": f"+key = '{AWS_KEY}'"})
    except RuntimeError as exc:
        sentry_sdk.capture_exception(exc)
    logging.getLogger("procrastinate.worker").error(
        "Job pr_command[42](author='alice', body='/ai-review rerun (please)') ended with status: Error %s",
        TOKEN,
        extra={"job": {"task_kwargs": {"body": "private comment"}}},
    )
    assert len(sentry_events) == 2
    frames = [
        frame
        for event in sentry_events
        for value in (event.get("exception") or {}).get("values", [])
        for frame in (value.get("stacktrace") or {}).get("frames", [])
    ]
    assert frames and all("vars" not in frame for frame in frames)
    for frame in frames:  # source context is this test's own code, which spells out the secrets on purpose
        for key in ("pre_context", "context_line", "post_context"):
            frame.pop(key, None)
    dumped = json.dumps(sentry_events, default=str)
    for leaked in (TOKEN, AWS_KEY, "alice", "private comment", "(please)"):
        assert leaked not in dumped
    log_event = sentry_events[1]
    assert "extra" not in log_event and "params" not in log_event["logentry"]
    assert "pr_command[42](...)" in log_event["logentry"]["message"]


def test_scrub_drops_breadcrumb_data_and_request_bodies():
    from prreview.observability.errors import _scrub

    event: dict[str, Any] = {
        "message": f"failed {TOKEN}",
        "threads": {"values": [{"stacktrace": {"frames": [{"function": "f", "vars": {"patch": AWS_KEY}}]}}]},
        "breadcrumbs": {"values": [{"message": f"review_pull_request[3](owner='acme') {TOKEN}", "data": {"x": 1}}]},
        "request": {
            "data": "{}",
            "cookies": "c",
            "query_string": "a=b",
            "headers": {"X-Hub-Signature-256": "sha256=x", "Accept": "*/*"},
        },
    }
    scrubbed = _scrub(event, {})
    assert TOKEN not in json.dumps(scrubbed) and AWS_KEY not in json.dumps(scrubbed)
    crumb = scrubbed["breadcrumbs"]["values"][0]
    assert "data" not in crumb and crumb["message"].startswith("review_pull_request[3](...)")
    assert set(scrubbed["request"]) == {"headers"} and scrubbed["request"]["headers"]["Accept"] == "*/*"
    assert scrubbed["request"]["headers"]["X-Hub-Signature-256"] == "[REDACTED]"


# ---------------------------------------------------------------- ap9: secure settings
def test_settings_default_to_prod_and_reject_published_or_missing_secrets(monkeypatch):
    monkeypatch.delenv("PRREVIEW_ENVIRONMENT", raising=False)
    default = Settings(_env_file=None)  # type: ignore[call-arg]
    assert default.environment == "prod" and default.github_webhook_secret.get_secret_value() == ""
    with pytest.raises(InsecureConfigurationError, match="PRREVIEW_GITHUB_WEBHOOK_SECRET: not set"):
        default.require_secrets("github_webhook_secret")
    for name in GUARDED_SECRETS:
        for published in ("dev-webhook-secret", "dev-sandbox-secret", "change-me", "Change-Me-Too "):
            with pytest.raises(ValidationError, match=f"PRREVIEW_{name.upper()}: publicly known"):
                Settings(_env_file=None, **{name: published})  # type: ignore[call-arg]
    strong = Settings(_env_file=None, github_webhook_secret="w" * 32, sandbox_shared_secret="s" * 32)  # type: ignore[call-arg]
    strong.require_secrets(*GUARDED_SECRETS)
    dev = Settings(_env_file=None, environment="dev", github_webhook_secret="change-me")  # type: ignore[call-arg]
    dev.require_secrets(*GUARDED_SECRETS)
    with pytest.raises(InsecureConfigurationError):
        create_app(default, sessions=object(), enqueuer=object(), control=object(), open_queue=False)


async def test_webhooks_signed_with_the_old_default_secret_are_rejected(settings):
    dev = settings.model_copy(update={"environment": "dev", "github_webhook_secret": SecretStr("")})
    app = create_app(dev, sessions=object(), enqueuer=object(), control=object(), open_queue=False)
    body = b'{"zen": "hi"}'
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        for secret in ("dev-webhook-secret", ""):
            resp = await client.post(
                "/webhooks/github",
                content=body,
                headers={"X-GitHub-Event": "ping", "X-GitHub-Delivery": "d", "X-Hub-Signature-256": sign(secret, body)},
            )
            assert resp.status_code == 401
    assert not verify_signature("", body, sign("", body))


def test_worker_requires_a_sandbox_secret_and_aborts_jobs_before_the_container_is_killed(monkeypatch, settings):
    from prreview.queue import app as queue_app_module

    captured: dict[str, Any] = {}

    class FakeQueueApp:
        @asynccontextmanager
        async def open_async(self) -> AsyncIterator[FakeQueueApp]:
            yield self

        async def run_worker_async(self, **kwargs: Any) -> None:
            captured.update(kwargs)

    monkeypatch.setattr(queue_app_module, "app", FakeQueueApp())
    configured = settings.model_copy(update={"worker_shutdown_timeout_s": 75.0})
    monkeypatch.setattr(cli, "get_settings", lambda: configured)
    assert cli.main(["worker", "--concurrency", "3"]) == 0
    assert captured["shutdown_graceful_timeout"] == 75.0 and captured["concurrency"] == 3
    assert set(captured["queues"]) == {"reviews", "control", "maintenance"}

    monkeypatch.delenv("PRREVIEW_ENVIRONMENT", raising=False)
    prod = Settings(_env_file=None, github_webhook_secret="w" * 32)  # type: ignore[call-arg]
    monkeypatch.setattr(cli, "get_settings", lambda: prod)
    captured.clear()
    with pytest.raises(InsecureConfigurationError, match="PRREVIEW_SANDBOX_SHARED_SECRET"):
        cli.main(["worker"])
    assert captured == {}


# ---------------------------------------------------------------- ap5 / ap12: unauthenticated request handling
def _webhook_app(settings: Settings) -> Any:
    return create_app(settings, sessions=FakeSessions(), enqueuer=object(), control=object(), open_queue=False)


async def _raw_post(app: Any, headers: dict[str, str], chunks: list[bytes]) -> tuple[int, int]:
    """Drive the ASGI app directly to count how much of the body it pulls."""
    pulled = 0
    statuses: list[int] = []

    async def receive() -> dict[str, Any]:
        nonlocal pulled
        if pulled < len(chunks):
            pulled += 1
            return {"type": "http.request", "body": chunks[pulled - 1], "more_body": pulled < len(chunks)}
        await asyncio.sleep(0)
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        if message["type"] == "http.response.start":
            statuses.append(message["status"])

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/webhooks/github",
        "raw_path": b"/webhooks/github",
        "query_string": b"",
        "root_path": "",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
        "client": ("203.0.113.9", 5555),
        "server": ("test", 80),
    }
    await app(scope, receive, send)
    return statuses[0], pulled


async def test_declared_oversized_webhook_body_is_refused_before_reading(settings):
    headers = {"X-GitHub-Event": "ping", "X-GitHub-Delivery": "d", "Content-Length": str(webhooks.MAX_BODY_BYTES + 1)}
    status, pulled = await _raw_post(_webhook_app(settings), headers, [b"{}"])
    assert (status, pulled) == (413, 0)
    status, pulled = await _raw_post(_webhook_app(settings), {**headers, "Content-Length": "12x"}, [b"{}"])
    assert (status, pulled) == (400, 0)


async def test_chunked_webhook_body_is_cut_off_at_the_cap(settings, monkeypatch):
    monkeypatch.setattr(webhooks, "MAX_BODY_BYTES", 1024)
    chunks = [b"x" * 512] * 64
    status, pulled = await _raw_post(_webhook_app(settings), {"X-GitHub-Event": "ping"}, chunks)
    assert status == 413 and pulled == 3


async def test_non_ascii_signature_header_is_rejected_instead_of_crashing(settings):
    app = _webhook_app(settings)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.post(
            "/webhooks/github",
            content=b"{}",
            headers={
                "X-GitHub-Event": "ping",
                "X-GitHub-Delivery": "d",
                "X-Hub-Signature-256": "sha256=\xe9".encode("latin-1"),
            },
        )
    assert resp.status_code == 401


# ---------------------------------------------------------------- ap10 / ap11: webhook dispatch
class RecordingControl:
    def __init__(self) -> None:
        self.commands: list[dict[str, Any]] = []

    async def command(self, **kwargs: Any) -> None:
        self.commands.append(kwargs)

    async def check_action(self, **kwargs: Any) -> None:  # pragma: no cover - not used here
        raise AssertionError(kwargs)


@pytest.fixture
def signed_client(settings, monkeypatch) -> Any:
    deliveries: list[str] = []
    audits: list[tuple[str, dict[str, Any]]] = []
    privatized: list[int] = []

    async def record_delivery(_s: Any, delivery_id: str, *_: Any) -> bool:
        deliveries.append(delivery_id)
        return True

    async def noop(*_: Any, **__: Any) -> None:
        return None

    async def append_audit(_s: Any, event: str, payload: dict[str, Any], **_: Any) -> None:
        audits.append((event, payload))

    async def privatize_repository(_s: Any, repo_id: int) -> list[str]:
        privatized.append(repo_id)
        return ["trace-public-1"]

    monkeypatch.setattr(repo, "record_delivery", record_delivery)
    monkeypatch.setattr(repo, "set_delivery_outcome", noop)
    monkeypatch.setattr(repo, "privatize_repository", privatize_repository)
    monkeypatch.setattr(webhooks, "append_audit", append_audit)
    control = RecordingControl()
    app = create_app(settings, sessions=FakeSessions(), enqueuer=object(), control=control, open_queue=False)

    async def post(event: str, payload: dict[str, Any]) -> httpx.Response:
        body = json.dumps(payload).encode()
        headers = {
            "X-GitHub-Event": event,
            "X-GitHub-Delivery": f"d-{len(deliveries)}",
            "X-Hub-Signature-256": sign("test-secret", body),
        }
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            return await client.post("/webhooks/github", content=body, headers=headers)

    return SimpleNamespace(post=post, control=control, audits=audits, privatized=privatized)


REPOSITORY = {"id": 42, "name": "shop", "full_name": "acme/shop", "private": False, "owner": {"login": "acme"}}


async def test_repository_privatized_event_hides_runs_and_records_public_traces(signed_client):
    resp = await signed_client.post(
        "repository", {"action": "privatized", "repository": {**REPOSITORY, "private": True}}
    )
    assert resp.status_code == 202 and resp.json()["status"] == "privatized"
    assert signed_client.privatized == [42]
    assert signed_client.audits == [
        ("repository_privatized", {"repo": "acme/shop", "repo_id": 42, "public_trace_ids": ["trace-public-1"]})
    ]
    resp = await signed_client.post("repository", {"action": "publicized", "repository": REPOSITORY})
    assert resp.json()["status"] == "ignored action" and signed_client.privatized == [42]


async def test_commands_carry_the_repository_visibility_from_the_signed_payload(signed_client):
    comment = {
        "action": "created",
        "installation": {"id": 11},
        "repository": REPOSITORY,
        "issue": {"number": 7, "pull_request": {"url": "x"}},
        "comment": {"body": "/ai-review rerun", "user": {"login": "maintainer", "type": "User"}},
    }
    resp = await signed_client.post("issue_comment", comment)
    assert resp.json()["status"] == "command dispatched"
    assert signed_client.control.commands[-1]["private"] is False
    without_flag = {**comment, "repository": {k: v for k, v in REPOSITORY.items() if k != "private"}}
    await signed_client.post("issue_comment", without_flag)
    assert signed_client.control.commands[-1]["private"] is True


async def test_rerun_command_forwards_visibility_to_the_enqueuer(settings):
    class Enqueuer:
        def __init__(self) -> None:
            self.reviews: list[dict[str, Any]] = []

        async def review(self, **kwargs: Any) -> bool:
            self.reviews.append(kwargs)
            return True

        async def resume(self, **kwargs: Any) -> None:  # pragma: no cover - not used here
            raise AssertionError(kwargs)

    res = FakeResources(settings, StubGraph())
    res.gh.repos["acme/shop"].permissions["maintainer"] = "write"
    enqueuer = Enqueuer()
    outcome = await handlers.handle_command(
        res,  # type: ignore[arg-type]
        enqueuer,
        installation_id=1,
        repo_id=42,
        owner="acme",
        repo_name="shop",
        number=7,
        author="maintainer",
        body="/ai-review rerun",
        private=False,
    )
    assert outcome == "rerun" and enqueuer.reviews[0]["private"] is False


# ---------------------------------------------------------------- ap10 / ap6 / gr7 / ap4: review jobs
async def test_first_phase_trace_uses_the_repository_visibility(settings, usage_calls):
    res = FakeResources(settings, StubGraph())
    await handlers.handle_review(res, **_review_kwargs(private=False))  # type: ignore[arg-type]
    await handlers.handle_review(res, **_review_kwargs())  # type: ignore[arg-type]
    assert [pr.private for pr in res.tracing.seen] == [False, True]


async def test_failed_review_bills_every_llm_call_and_purges_its_checkpoints(settings, usage_calls):
    res = FakeResources(settings, StubGraph(exc=RuntimeError("sandbox exploded")))
    with pytest.raises(RuntimeError, match="sandbox exploded"):
        await handlers.handle_review(res, **_review_kwargs())  # type: ignore[arg-type]
    (billed,) = usage_calls
    assert billed["cost_usd"] == pytest.approx(0.04) and billed["input_tokens"] == 1800
    assert billed["output_tokens"] == 180 and len(billed["usage"]) == 2 and billed["latency_s"] is not None
    assert res.graph.checkpointer.deleted == ["run_1"]
    assert res.recorder.runs["run_1"]["status"] == "failed"


async def test_cancelled_review_is_failed_billed_and_its_check_run_closed(settings, usage_calls):
    res = FakeResources(settings, StubGraph(exc=asyncio.CancelledError()))
    res.gh.check_runs[77] = {"status": "in_progress"}
    with pytest.raises(asyncio.CancelledError):
        await handlers.handle_review(res, **_review_kwargs())  # type: ignore[arg-type]
    assert res.recorder.runs["run_1"]["status"] == "failed"
    assert res.recorder.runs["run_1"]["error"].startswith("interrupted")
    assert res.gh.check_runs[77]["output"]["title"] == "Review interrupted"
    assert usage_calls[0]["cost_usd"] == pytest.approx(0.04) and res.graph.checkpointer.deleted == ["run_1"]


async def test_successful_and_paused_reviews_bill_usage_and_keep_pending_checkpoints(settings, usage_calls):
    res = FakeResources(
        settings, StubGraph(result={"status": "awaiting_approval", "__interrupt__": [SimpleNamespace(id="i")]})
    )
    await handlers.handle_review(res, **_review_kwargs())  # type: ignore[arg-type]
    assert res.graph.checkpointer.deleted == [] and usage_calls[0]["input_tokens"] == 1800
    res.graph.result = {"status": "completed"}
    await handlers.handle_review(res, **_review_kwargs())  # type: ignore[arg-type]
    assert res.graph.checkpointer.deleted == ["run_1"]


async def test_failed_resume_bills_and_purges_but_stale_approvals_do_not(settings, usage_calls, monkeypatch):
    run = ReviewRun(
        id="run_1",
        installation_id=1,
        repo_id=42,
        repo_full_name="acme/shop",
        pr_number=7,
        head_sha="abc",
        base_sha="def",
        public=True,
        status="awaiting_approval",
    )

    async def get_run(_s: Any, run_id: str) -> ReviewRun:
        return run

    monkeypatch.setattr(repo, "get_run", get_run)
    res = FakeResources(settings, StubGraph(exc=RuntimeError("publish failed")))
    resume = {"run_id": "run_1", "interrupt_id": "i-1", "action": "publish", "actor": "maintainer", "source": "comment"}
    assert await handlers.handle_resume(res, **resume) is None  # type: ignore[arg-type]
    assert usage_calls == [] and res.graph.checkpointer.deleted == []
    res.graph.interrupts = ["i-1"]
    with pytest.raises(RuntimeError, match="publish failed"):
        await handlers.handle_resume(res, **resume)  # type: ignore[arg-type]
    assert usage_calls[0]["cost_usd"] == pytest.approx(0.04) and res.graph.checkpointer.deleted == ["run_1"]


def test_meter_usage_reports_every_attempt():
    meter = CostMeter()
    meter.record("diff_triage", Usage(model="fast", input_tokens=10, output_tokens=2, cost_usd=0.001, latency_s=0.5))
    meter.record("diff_triage", Usage(model="fast", input_tokens=12, output_tokens=3, cost_usd=0.002, latency_s=0.25))
    usage = handlers.meter_usage(meter)
    assert usage["cost_usd"] == pytest.approx(0.003) and (usage["input_tokens"], usage["output_tokens"]) == (22, 5)
    assert [u["task"] for u in usage["usage"]] == ["diff_triage", "diff_triage"]


# ---------------------------------------------------------------- ap4 / ap6 / in11: maintenance sweeps
def _run(**fields: Any) -> ReviewRun:
    base: dict[str, Any] = {
        "id": "run_9",
        "installation_id": 1,
        "repo_id": 42,
        "repo_full_name": "acme/shop",
        "pr_number": 7,
        "status": "running",
        "check_run_id": 77,
    }
    return ReviewRun(**{**base, **fields})


@pytest.fixture
def run_store(monkeypatch) -> dict[str, Any]:
    store: dict[str, Any] = {"updates": [], "audits": [], "runs": {}}

    async def update_run(_s: Any, run_id: str, **fields: Any) -> None:
        store["updates"].append((run_id, fields))

    async def get_run(_s: Any, run_id: str) -> ReviewRun | None:
        return store["runs"].get(run_id)

    async def append_audit(_s: Any, event: str, payload: dict[str, Any], **kwargs: Any) -> None:
        store["audits"].append((event, kwargs.get("run_id")))

    monkeypatch.setattr(repo, "update_run", update_run)
    monkeypatch.setattr(repo, "get_run", get_run)
    monkeypatch.setattr(maintenance, "append_audit", append_audit)
    return store


class FakeJobManager:
    def __init__(self, jobs: list[Any]) -> None:
        self.jobs = jobs
        self.finished: list[int] = []
        self.deleted_hours: list[int] = []

    async def get_stalled_jobs(self, **kwargs: Any) -> list[Any]:
        self.seconds = kwargs["seconds_since_heartbeat"]
        return self.jobs

    async def finish_job_by_id_async(self, job_id: int, status: Any, delete_job: bool) -> None:
        if job_id == 3:
            raise RuntimeError("Job was not found or not in doing status")
        self.finished.append(job_id)

    async def delete_old_jobs(self, nb_hours: int, **_: Any) -> None:
        self.deleted_hours.append(nb_hours)


async def test_stalled_review_jobs_release_their_lock_and_fail_their_run(settings, run_store):
    gh = FakeGitHub()
    gh.check_runs[77] = {"status": "in_progress"}
    run_store["runs"]["run_9"] = _run()
    jobs = FakeJobManager(
        [
            SimpleNamespace(id=1, task_name="review_pull_request", lock="review-42-7", task_kwargs={"run_id": "run_9"}),
            SimpleNamespace(id=2, task_name="pr_command", lock=None, task_kwargs={}),
            SimpleNamespace(id=3, task_name="review_pull_request", lock="review-1-1", task_kwargs={"run_id": "x"}),
            SimpleNamespace(id=None, task_name="pr_command", lock=None, task_kwargs={}),
        ]
    )
    checkpointer = RecordingCheckpointer()
    outcome = await maintenance.recover_stalled_jobs(
        settings, FakeSessions(), SimpleNamespace(for_installation=lambda _i: gh), checkpointer, jobs
    )  # type: ignore[arg-type]
    assert outcome == {"stalled": 4, "recovered": 2, "runs_failed": 1}
    assert jobs.finished == [1, 2] and jobs.seconds == settings.stalled_job_after_s
    assert run_store["updates"][0][0] == "run_9" and run_store["updates"][0][1]["status"] == "failed"
    assert gh.check_runs[77]["output"]["title"] == "Review interrupted" and gh.check_runs[77]["actions"] == []
    assert checkpointer.deleted == ["run_9"] and run_store["audits"] == [("review_failed", "run_9")]


async def test_stale_approvals_expire_with_their_check_run_and_checkpoints(settings, run_store, monkeypatch):
    stale = _run(status="awaiting_approval")
    seen: list[Any] = []

    async def stale_awaiting_runs(_s: Any, before: Any) -> list[ReviewRun]:
        seen.append(before)
        return [stale]

    monkeypatch.setattr(repo, "stale_awaiting_runs", stale_awaiting_runs)

    class BrokenGitHub:
        async def update_check_run(self, *_: Any) -> None:
            raise RuntimeError("installation suspended")

    checkpointer = RecordingCheckpointer()
    github = SimpleNamespace(for_installation=lambda _i: BrokenGitHub())
    assert await maintenance.expire_stale_approvals(settings, FakeSessions(), github, checkpointer) == 1  # type: ignore[arg-type]
    assert run_store["updates"] == [("run_9", {"status": "expired", "error": None})]
    assert checkpointer.deleted == ["run_9"] and run_store["audits"] == [("approval_expired", "run_9")]


async def test_retention_purge_reports_and_deletes_expired_data(settings, monkeypatch):
    calls: dict[str, Any] = {}

    async def purge_runs(_s: Any, before: Any, *, dry_run: bool) -> tuple[list[str], int]:
        calls["runs_dry_run"] = dry_run
        return ["run_old"], 3

    async def counted(_s: Any, before: Any, *, dry_run: bool) -> int:
        return 4

    async def audit_count(_s: Any, before: Any) -> int:
        return 5

    async def threads(_s: Any) -> list[str]:
        return ["run_done", "run_old"]

    monkeypatch.setattr(repo, "purge_runs", purge_runs)
    monkeypatch.setattr(repo, "purge_webhook_deliveries", counted)
    monkeypatch.setattr(repo, "purge_uninstalled_installations", counted)
    monkeypatch.setattr(repo, "count_audit_entries_before", audit_count)
    monkeypatch.setattr(repo, "finished_checkpoint_threads", threads)
    checkpointer = RecordingCheckpointer()
    jobs = FakeJobManager([])
    report = await maintenance.purge_expired_data(
        settings,
        FakeSessions(),  # type: ignore[arg-type]
        checkpointer=checkpointer,
        jobs=jobs,
        dry_run=True,
    )
    assert report == {
        "dry_run": True,
        "findings": 3,
        "runs": 1,
        "webhook_deliveries": 4,
        "uninstalled_installations": 4,
        "audit_entries_due_for_archival": 5,
        "checkpoint_threads": 2,
        "queue_jobs": 2,
    }
    assert checkpointer.deleted == [] and jobs.deleted_hours == []
    report = await maintenance.purge_expired_data(
        settings,
        FakeSessions(),  # type: ignore[arg-type]
        checkpointer=checkpointer,
        jobs=jobs,
    )
    assert report["dry_run"] is False and checkpointer.deleted == ["run_done", "run_old"]
    assert jobs.deleted_hours == [settings.retention_jobs_days * 24] and calls["runs_dry_run"] is False


# ---------------------------------------------------------------- ap7: audit anchors
def test_audit_anchors_are_signed_and_tamper_evident():
    report = ChainReport(entries=3, valid=True, last_id=9, last_hash="h" * 64, last_ts="2026-11-08T00:00:00+00:00")
    anchor = make_anchor(report, key="anchor-key")
    assert anchor.signature and anchor_signature_problem(anchor, "anchor-key") is None
    restored = AuditAnchor.from_json(json.loads(json.dumps(anchor.to_json())))
    assert restored == anchor
    forged = dataclasses.replace(restored, entries=2)
    assert anchor_signature_problem(forged, "anchor-key") == "anchor signature mismatch"
    assert (
        anchor_signature_problem(dataclasses.replace(anchor, signature="\xe9"), "anchor-key")
        == "anchor signature mismatch"
    )
    assert anchor_signature_problem(make_anchor(report), "anchor-key") == "anchor is not signed"
    assert anchor_signature_problem(anchor, None) == "anchor is signed but PRREVIEW_AUDIT_ANCHOR_KEY is not set"
    assert "signature" not in make_anchor(report).to_json()
    with pytest.raises(ValueError, match="invalid or empty"):
        make_anchor(ChainReport(entries=0, valid=True))
    with pytest.raises(ValueError, match="invalid audit anchor"):
        AuditAnchor.from_json({"id": "x"})


def test_cli_exposes_anchor_verify_and_purge_commands():
    parser = cli.build_parser()
    args = parser.parse_args(["audit-verify", "--anchor", "a.json", "--anchor", "{}", "--from-anchor", "b.json"])
    assert args.anchor == ["a.json", "{}"] and args.from_anchor == "b.json"
    args = parser.parse_args(["audit-anchor", "--id", "5", "--output", "anchor.json"])
    assert args.id == 5 and str(args.output) == "anchor.json"
    assert parser.parse_args(["purge", "--dry-run"]).dry_run and not parser.parse_args(["purge"]).dry_run


# ---------------------------------------------------------------- gh13: streaming archive download
class ArchiveServer:
    """GitHub API (githubkit's HTTP stack, httpx2 when installed) redirecting to codeload (plain httpx)."""

    def __init__(self, *, chunks: int, content_length: str | None = None, status: int = 200, redirect: bool = True):
        self.chunks = chunks
        self.produced = 0
        self.content_length = content_length
        self.status = status
        self.redirect = redirect
        self.api_auth: list[str | None] = []
        self.codeload_auth: list[str | None] = []

    async def _body(self) -> AsyncIterator[bytes]:
        for _ in range(self.chunks):
            self.produced += 1
            yield b"x" * 65536

    def _headers(self) -> dict[str, str]:
        return {"Content-Length": self.content_length} if self.content_length else {}

    def api(self, request: Any) -> Any:
        from githubkit._httpx import httpx as githubkit_http

        assert request.url.path == "/repos/acme/shop/tarball/abc123"
        self.api_auth.append(request.headers.get("authorization"))
        if self.redirect:
            return githubkit_http.Response(
                302, headers={"Location": "https://codeload.github.com/acme/shop/legacy.tar.gz/abc123?token=t"}
            )
        return githubkit_http.Response(self.status, headers=self._headers(), content=self._body())

    def codeload(self, request: httpx.Request) -> httpx.Response:
        assert request.url.host == "codeload.github.com" and request.url.params["token"] == "t"
        self.codeload_auth.append(request.headers.get("authorization"))
        return httpx.Response(self.status, headers=self._headers(), content=self._body())

    def gateway(self) -> Any:
        from githubkit import GitHub
        from githubkit._httpx import httpx as githubkit_http

        from prreview.github.githubkit_gateway import GitHubKitGateway

        client = GitHub("test-token", async_transport=githubkit_http.MockTransport(self.api))
        return GitHubKitGateway(client, archive_transport=httpx.MockTransport(self.codeload))


async def test_tarball_download_stops_reading_once_the_cap_is_exceeded(monkeypatch):
    from prreview.github import githubkit_gateway
    from prreview.github.gateway import GitHubError

    monkeypatch.setattr(githubkit_gateway, "MAX_TARBALL_BYTES", 4 * 65536)
    server = ArchiveServer(chunks=200)
    with pytest.raises(GitHubError, match="too large"):
        await server.gateway().download_tarball("acme", "shop", "abc123")
    assert server.produced == 5
    assert server.api_auth[0] and server.codeload_auth == [None]  # the token never leaves the API host

    declared = ArchiveServer(chunks=200, content_length=str(10**12))
    with pytest.raises(GitHubError, match="too large"):
        await declared.gateway().download_tarball("acme", "shop", "abc123")
    assert declared.produced == 0

    direct = ArchiveServer(chunks=200, redirect=False)  # no redirect: the API body itself is capped
    with pytest.raises(GitHubError, match="too large"):
        await direct.gateway().download_tarball("acme", "shop", "abc123")
    assert direct.produced == 5

    small = ArchiveServer(chunks=2)
    assert len(await small.gateway().download_tarball("acme", "shop", "abc123")) == 2 * 65536

    missing = ArchiveServer(chunks=1, status=404)
    with pytest.raises(GitHubError, match="HTTP 404"):
        await missing.gateway().download_tarball("acme", "shop", "abc123")

    unreachable = ArchiveServer(chunks=1)

    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    unreachable.codeload = refuse  # type: ignore[method-assign]
    with pytest.raises(GitHubError, match="connection refused"):
        await unreachable.gateway().download_tarball("acme", "shop", "abc123")


def test_app_clients_route_archive_downloads_through_the_given_transport(settings, monkeypatch):
    from prreview.github.githubkit_gateway import GitHubAppClients

    monkeypatch.setattr(type(settings), "private_key_pem", lambda self: "-----BEGIN PRIVATE KEY-----\nx\n")
    configured = settings.model_copy(update={"github_app_id": 1})
    transport = httpx.MockTransport(lambda request: httpx.Response(200))
    gateway = GitHubAppClients(configured, archive_transport=transport).for_installation(7)
    assert gateway._archive_transport is transport
    assert GitHubAppClients(configured).for_installation(7)._archive_transport is None
