"""Database-free unit tests of the API, dashboard, GitHub gateway and operator CLI (the integration suite covers
the same paths against PostgreSQL)."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from prreview import cli
from prreview.api import webhooks
from prreview.api.app import create_app
from prreview.config import Settings
from prreview.github.fake import FakeGitHub, FakeGitHubFactory
from prreview.github.gateway import GitHubError
from prreview.github.webhook_security import sign
from prreview.persistence import audit
from prreview.persistence import repository as repo
from prreview.persistence.audit import ChainReport, make_anchor
from prreview.persistence.models import FindingRecord, ReviewRun
from prreview.queue import handlers
from tests.unit.fakes_app import FakeEngine, FakeSession, FakeSessions

REPOSITORY = {"id": 42, "name": "shop", "full_name": "acme/shop", "private": False, "owner": {"login": "acme"}}


# ---------------------------------------------------------------- webhook dispatch
class RecordingEnqueuer:
    def __init__(self, admitted: bool = True) -> None:
        self.admitted = admitted
        self.reviews: list[dict[str, Any]] = []

    async def review(self, **kwargs: Any) -> bool:
        if kwargs.get("number") == 666:
            raise RuntimeError("queue unavailable")
        self.reviews.append(kwargs)
        return self.admitted

    async def resume(self, **kwargs: Any) -> None:  # pragma: no cover - not used by the API
        raise AssertionError(kwargs)


class RecordingControl:
    def __init__(self) -> None:
        self.actions: list[dict[str, Any]] = []

    async def check_action(self, **kwargs: Any) -> None:
        self.actions.append(kwargs)

    async def command(self, **kwargs: Any) -> None:  # pragma: no cover - covered by the regression tests
        raise AssertionError(kwargs)


@pytest.fixture
def api(settings, monkeypatch) -> Any:
    state: dict[str, Any] = {"seen": set(), "forgotten": [], "outcomes": {}, "installations": [], "audits": []}

    async def record_delivery(_s: Any, delivery_id: str, *_: Any) -> bool:
        if delivery_id in state["seen"]:
            return False
        state["seen"].add(delivery_id)
        return True

    async def forget_delivery(_s: Any, delivery_id: str) -> None:
        state["forgotten"].append(delivery_id)

    async def set_delivery_outcome(_s: Any, delivery_id: str, outcome: str) -> None:
        state["outcomes"][delivery_id] = outcome

    async def upsert_installation(_s: Any, installation_id: int, login: str, kind: str, **kwargs: Any) -> None:
        state["installations"].append(("upsert", installation_id, login, kwargs["allowlisted"]))

    async def mark_installation_deleted(_s: Any, installation_id: int) -> None:
        state["installations"].append(("deleted", installation_id))

    async def append_audit(_s: Any, event: str, payload: dict[str, Any], **_: Any) -> None:
        state["audits"].append(event)

    monkeypatch.setattr(repo, "record_delivery", record_delivery)
    monkeypatch.setattr(repo, "forget_delivery", forget_delivery)
    monkeypatch.setattr(repo, "set_delivery_outcome", set_delivery_outcome)
    monkeypatch.setattr(repo, "upsert_installation", upsert_installation)
    monkeypatch.setattr(repo, "mark_installation_deleted", mark_installation_deleted)
    monkeypatch.setattr(webhooks, "append_audit", append_audit)
    configured = settings.model_copy(update={"bootstrap_allowlist": ["acme"], "github_app_id": 4242})
    enqueuer, control = RecordingEnqueuer(), RecordingControl()
    app = create_app(configured, sessions=FakeSessions(), enqueuer=enqueuer, control=control, open_queue=False)

    async def post(event: str, payload: dict[str, Any] | bytes, *, delivery: str | None = None) -> httpx.Response:
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        headers = {
            "X-GitHub-Event": event,
            "X-GitHub-Delivery": delivery or f"d-{len(state['seen'])}",
            "X-Hub-Signature-256": sign("test-secret", body),
        }
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            return await client.post("/webhooks/github", content=body, headers=headers)

    return SimpleNamespace(post=post, state=state, enqueuer=enqueuer, control=control)


def _pr_event(action: str = "opened", *, number: int = 7, draft: bool = False) -> dict[str, Any]:
    return {
        "action": action,
        "installation": {"id": 11},
        "repository": REPOSITORY,
        "pull_request": {"number": number, "draft": draft, "head": {"sha": "abc"}},
    }


async def test_webhook_basics_dedupe_validate_and_ignore(api):
    assert (await api.post("ping", {"zen": "hi"}, delivery="p1")).json()["status"] == "pong"
    assert (await api.post("ping", {"zen": "hi"}, delivery="p1")).json()["status"] == "duplicate"
    assert (await api.post("ping", b"{not json", delivery="p2")).status_code == 400
    assert (await api.post("", {"zen": "hi"})).status_code == 400
    assert (await api.post("star", {"action": "created"})).json()["status"] == "ignored"
    assert api.state["outcomes"]["p1"] == "pong"


async def test_webhook_installation_events_update_the_allowlist(api):
    created = {"action": "created", "installation": {"id": 5, "account": {"login": "acme", "type": "Organization"}}}
    await api.post("installation", created)
    await api.post("installation", {**created, "action": "deleted"})
    await api.post("installation", {**created, "installation": {"id": 6, "account": {"login": "mallory"}}})
    assert api.state["installations"] == [("upsert", 5, "acme", True), ("deleted", 5), ("upsert", 6, "mallory", False)]
    assert api.state["audits"] == ["installation_created", "installation_deleted", "installation_created"]


async def test_webhook_pull_request_events_are_admitted_through_the_enqueuer(api):
    assert (await api.post("pull_request", _pr_event())).json()["status"] == "queued"
    review = api.enqueuer.reviews[-1]
    assert (
        review["private"] is False and review["account_login"] == "acme" and review["trigger"] == "pull_request.opened"
    )
    assert (await api.post("pull_request", _pr_event("closed"))).json()["status"] == "ignored action"
    assert (await api.post("pull_request", _pr_event(draft=True))).json()["status"] == "draft"
    api.enqueuer.admitted = False
    assert (await api.post("pull_request", _pr_event("synchronize"))).json()["status"] == "not admitted"
    with pytest.raises(RuntimeError, match="queue unavailable"):
        await api.post("pull_request", _pr_event(number=666), delivery="broken")
    assert api.state["forgotten"] == ["broken"]


async def test_webhook_check_run_events(api):
    check_run = {"id": 99, "app": {"id": 4242}, "head_sha": "abc", "pull_requests": [{"number": 7}]}
    base = {"installation": {"id": 11}, "repository": REPOSITORY, "sender": {"login": "maintainer"}}
    action = {
        **base,
        "action": "requested_action",
        "check_run": check_run,
        "requested_action": {"identifier": "publish"},
    }
    assert (await api.post("check_run", action)).json()["status"] == "action dispatched"
    assert api.control.actions[-1]["identifier"] == "publish" and api.control.actions[-1]["actor"] == "maintainer"
    other_app = {**action, "check_run": {**check_run, "app": {"id": 1}}}
    assert (await api.post("check_run", other_app)).json()["status"] == "other app"
    rerequested = {**base, "action": "rerequested", "check_run": check_run}
    assert (await api.post("check_run", rerequested)).json()["status"] == "queued"
    assert api.enqueuer.reviews[-1]["trigger"] == "check_run.rerequested"
    no_pr = {**rerequested, "check_run": {**check_run, "pull_requests": []}}
    assert (await api.post("check_run", no_pr)).json()["status"] == "no pull request"
    assert (await api.post("check_run", {**base, "action": "completed", "check_run": check_run})).json()[
        "status"
    ] == "ignored action"


async def test_webhook_issue_comments_that_are_not_commands_are_ignored(api):
    comment = {
        "action": "created",
        "installation": {"id": 11},
        "repository": REPOSITORY,
        "issue": {"number": 7, "pull_request": {"url": "x"}},
        "comment": {"body": "looks good", "user": {"login": "dev", "type": "User"}},
    }
    assert (await api.post("issue_comment", {**comment, "action": "edited"})).json()["status"] == "ignored action"
    assert (await api.post("issue_comment", comment)).json()["status"] == "not a command"
    bot = {**comment, "comment": {"body": "/ai-review rerun", "user": {"login": "x[bot]", "type": "Bot"}}}
    assert (await api.post("issue_comment", bot)).json()["status"] == "bot comment"


# ---------------------------------------------------------------- dashboard, health and lifespan
async def test_dashboard_pages_render_public_runs_only(settings, monkeypatch):
    public = ReviewRun(
        id="run_pub",
        repo_full_name="acme/shop",
        pr_number=7,
        head_sha="abcdef1234567",
        public=True,
        status="completed",
        cost_usd=0.0123,
        input_tokens=10,
        output_tokens=2,
        counts={"critical": 1},
        usage=[
            {"task": "summary", "model": "m", "input_tokens": 1, "output_tokens": 1, "cost_usd": 0.1, "latency_s": 1}
        ],
        trace_url="https://cloud.langfuse.com/trace/1",
    )
    private = ReviewRun(id="run_priv", repo_full_name="acme/secret", pr_number=1, public=False, status="completed")
    finding = FindingRecord(
        run_id="run_pub",
        severity="critical",
        title="SQL injection",
        path="app/db.py",
        start_line=6,
        cwe=["CWE-89"],
        owasp=["A03"],
        evidence=[{"kind": "poc_reproduced"}],
        fingerprint="f" * 20,
        needs_verification=False,
    )
    stats = {
        "days": 30,
        "runs": 2,
        "completed": 2,
        "awaiting_approval": 0,
        "repositories": 2,
        "findings_by_severity": {"critical": 1},
        "latency_p50_s": 12.0,
        "latency_p95_s": 30.0,
        "cost_p50_usd": 0.01,
        "cost_p95_usd": 0.02,
        "cost_total_usd": 0.03,
    }
    runs = {"run_pub": public, "run_priv": private}

    async def dashboard_stats(_s: Any) -> dict[str, Any]:
        return stats

    async def recent_public_runs(_s: Any, limit: int) -> list[ReviewRun]:
        return [public]

    async def get_run(_s: Any, run_id: str) -> ReviewRun | None:
        return runs.get(run_id)

    async def findings_for_run(_s: Any, run_id: str) -> list[FindingRecord]:
        return [finding]

    for name, fake in {
        "dashboard_stats": dashboard_stats,
        "recent_public_runs": recent_public_runs,
        "get_run": get_run,
        "findings_for_run": findings_for_run,
    }.items():
        monkeypatch.setattr(repo, name, fake)
    app = create_app(settings, sessions=FakeSessions(), enqueuer=object(), control=object(), open_queue=False)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        index = await client.get("/")
        assert index.status_code == 200 and "acme/shop" in index.text and "acme/secret" not in index.text
        assert (await client.get("/partials/stats")).status_code == 200
        assert (await client.get("/api/stats")).json()["runs"] == 2
        detail = await client.get("/runs/run_pub")
        assert detail.status_code == 200 and "SQL injection" in detail.text
        hidden = await client.get("/runs/run_priv")
        assert "private repository" in hidden.text and "acme/secret" not in hidden.text
        assert (await client.get("/runs/missing")).status_code == 404
        health = await client.get("/healthz")
        assert health.json()["status"] == "ok" and health.headers["X-Frame-Options"] == "DENY"
        assert (await client.get("/readyz")).json()["status"] == "ready"


async def test_readiness_fails_closed_and_lifespan_wires_default_collaborators(settings):
    down = create_app(
        settings, sessions=FakeSessions(FakeSession(fail=True)), enqueuer=object(), control=object(), open_queue=False
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=down), base_url="http://test") as client:
        resp = await client.get("/readyz")
    assert resp.status_code == 503
    app = create_app(settings, open_queue=False)
    async with app.router.lifespan_context(app):
        assert app.state.sessions is not None
        assert type(app.state.enqueuer).__name__ == "ProcrastinateEnqueuer"
        assert isinstance(app.state.control, webhooks.ProcrastinateControl)


# ---------------------------------------------------------------- GitHub gateway (githubkit) API methods
def _github(handler: Callable[[Any], Any]) -> Any:
    from githubkit import GitHub
    from githubkit._httpx import httpx as githubkit_http

    from prreview.github.githubkit_gateway import GitHubKitGateway

    return GitHubKitGateway(
        GitHub("test-token", auto_retry=False, async_transport=githubkit_http.MockTransport(handler))
    )


async def test_githubkit_gateway_speaks_the_rest_api():
    from githubkit._httpx import httpx as githubkit_http
    from githubkit.exception import RequestFailed

    calls: list[tuple[str, str]] = []

    def handler(request: Any) -> Any:
        method, path = request.method, request.url.path
        calls.append((method, path))
        json_body = json.loads(request.content) if request.content else None
        routes: dict[tuple[str, str], Any] = {
            ("GET", "/repos/acme/shop/pulls/7"): {"number": 7},
            ("GET", "/repos/acme/shop/git/trees/sha1"): {
                "tree": [{"path": "a.py", "type": "blob"}, {"path": "dir", "type": "tree"}]
            },
            ("POST", "/repos/acme/shop/check-runs"): {"id": 5},
            ("PATCH", "/repos/acme/shop/check-runs/5"): {"id": 5},
            ("POST", "/repos/acme/shop/pulls/7/reviews"): {"id": 9},
            ("POST", "/repos/acme/shop/issues/7/comments"): {"id": 11, "echo": json_body},
            ("PUT", "/repos/acme/shop/pulls/7/reviews/9/dismissals"): {"id": 9},
            # A custom role: role_name is its name, permission the base access that authorizes.
            ("GET", "/repos/acme/shop/collaborators/bob/permission"): {"permission": "write", "role_name": "developer"},
        }
        if path == "/repos/acme/shop/pulls/7/files":
            page = int(request.url.params["page"])
            return githubkit_http.Response(
                200, json=[{"filename": f"f{page}-{i}"} for i in range(100 if page == 1 else 3)]
            )
        if path == "/repos/acme/shop/pulls/7/reviews" and method == "GET":
            page = int(request.url.params["page"])
            return githubkit_http.Response(
                200, json=[{"id": page * 1000 + i, "state": "COMMENTED"} for i in range(100 if page == 1 else 2)]
            )
        if path.startswith("/repos/acme/shop/contents/"):
            name = path.rsplit("/", 1)[-1]
            bodies = {"a.py": b"print('hi')\n", "big.bin": b"x" * (2 * 1024 * 1024 + 1), "img.png": b"\x89PNG\x00\x00"}
            if name == "forbidden.py":
                return githubkit_http.Response(403, json={"message": "Resource not accessible"})
            if name not in bodies:
                return githubkit_http.Response(404, json={"message": "Not Found"})
            return githubkit_http.Response(200, content=bodies[name])
        if path == "/repos/acme/shop/collaborators/eve/permission":
            return githubkit_http.Response(404, json={"message": "Not Found"})
        if path == "/repos/acme/shop/collaborators/err/permission":
            return githubkit_http.Response(422, json={"message": "Validation Failed"})
        return githubkit_http.Response(200, json=routes[(method, path)])

    gh = _github(handler)
    assert (await gh.get_pull_request("acme", "shop", 7))["number"] == 7
    assert len(await gh.list_pull_request_files("acme", "shop", 7)) == 103
    reviews = await gh.list_reviews("acme", "shop", 7)
    assert len(reviews) == 102 and reviews[-1]["id"] == 2001
    assert await gh.get_file_text("acme", "shop", "a.py", "main") == "print('hi')\n"
    assert await gh.get_file_text("acme", "shop", "missing.py", "main") is None
    assert await gh.get_file_text("acme", "shop", "big.bin", "main") is None
    assert await gh.get_file_text("acme", "shop", "img.png", "main") is None
    with pytest.raises(GitHubError, match=r"forbidden\.py"):
        await gh.get_file_text("acme", "shop", "forbidden.py", "main")
    assert await gh.get_tree_paths("acme", "shop", "sha1") == ["a.py"]
    assert await gh.create_check_run("acme", "shop", {"name": "x"}) == 5
    await gh.update_check_run("acme", "shop", 5, {"status": "completed"})
    assert await gh.create_review("acme", "shop", 7, {"event": "COMMENT"}) == 9
    assert await gh.create_issue_comment("acme", "shop", 7, "hello") == 11
    await gh.dismiss_review("acme", "shop", 7, 9, "stale")
    assert await gh.get_permission("acme", "shop", "bob") == "write"
    assert await gh.get_permission("acme", "shop", "eve") == "none"
    with pytest.raises(RequestFailed):
        await gh.get_permission("acme", "shop", "err")
    assert ("PUT", "/repos/acme/shop/pulls/7/reviews/9/dismissals") in calls


def test_github_app_clients_need_credentials_and_cache_installation_gateways(settings):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    from prreview.github.githubkit_gateway import GitHubAppClients

    with pytest.raises(GitHubError, match="must be configured"):
        GitHubAppClients(settings)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    configured = settings.model_copy(update={"github_app_id": 4242, "github_private_key": SecretStr(pem)})
    clients = GitHubAppClients(configured)
    assert clients.for_installation(1) is clients.for_installation(1)
    assert clients.for_installation(2) is not clients.for_installation(1)


# ---------------------------------------------------------------- control handlers
async def _record_nothing(*_args: Any, **_kwargs: Any) -> None:
    return None


@pytest.fixture
def control_res(settings, monkeypatch) -> Any:
    gh = FakeGitHub()
    gh.add_repo("acme", "shop", repo_id=42)
    gh.repos["acme/shop"].permissions["maintainer"] = "maintain"
    audits: list[str] = []
    paused: list[bool] = []
    awaiting = ReviewRun(id="run_1", status="awaiting_approval", interrupt_id="int-1")

    async def append_audit(_s: Any, event: str, *_: Any, **__: Any) -> None:
        audits.append(event)

    async def set_repo_paused(_s: Any, _repo_id: int, value: bool) -> None:
        paused.append(value)

    async def awaiting_run(_s: Any, _repo_id: int, _number: int) -> ReviewRun:
        return awaiting

    async def run_by_check_run(_s: Any, check_run_id: int) -> ReviewRun | None:
        return awaiting if check_run_id == 5 else None

    monkeypatch.setattr(handlers, "append_audit", append_audit)
    monkeypatch.setattr(repo, "set_repo_paused", set_repo_paused)
    monkeypatch.setattr(handlers, "record_repository", _record_nothing)
    monkeypatch.setattr(repo, "awaiting_run", awaiting_run)
    monkeypatch.setattr(repo, "run_by_check_run", run_by_check_run)
    res = SimpleNamespace(settings=settings, sessions=FakeSessions(), github=FakeGitHubFactory(gh))
    return SimpleNamespace(res=res, gh=gh, audits=audits, paused=paused)


class ResumeRecorder:
    def __init__(self) -> None:
        self.resumed: list[dict[str, Any]] = []

    async def review(self, **_: Any) -> bool:  # pragma: no cover - not used here
        return False

    async def resume(self, **kwargs: Any) -> None:
        self.resumed.append(kwargs)


async def test_control_handlers_check_permissions_and_resume_pending_reviews(control_res):
    res, enqueuer = control_res.res, ResumeRecorder()
    action = {"installation_id": 1, "owner": "acme", "repo_name": "shop", "check_run_id": 5}
    assert await handlers.handle_check_action(res, enqueuer, identifier="bogus", actor="maintainer", **action) == (
        "unknown action"
    )
    assert await handlers.handle_check_action(res, enqueuer, identifier="publish", actor="ghost", **action) == (
        "forbidden"
    )
    assert await handlers.handle_check_action(res, enqueuer, identifier="publish", actor="maintainer", **action) == (
        "resumed"
    )
    other = {**action, "check_run_id": 6}
    assert await handlers.handle_check_action(res, enqueuer, identifier="publish", actor="maintainer", **other) == (
        "no pending approval"
    )
    command = {"installation_id": 1, "repo_id": 42, "owner": "acme", "repo_name": "shop", "number": 7}
    assert await handlers.handle_command(res, enqueuer, author="maintainer", body="not a command", **command) == (
        "ignored"
    )
    assert await handlers.handle_command(res, enqueuer, author="dev", body="/ai-review help", **command) == "help"
    assert await handlers.handle_command(res, enqueuer, author="dev", body="/ai-review stop", **command) == "forbidden"
    assert await handlers.handle_command(res, enqueuer, author="maintainer", body="/ai-review stop", **command) == (
        "stop"
    )
    assert await handlers.handle_command(res, enqueuer, author="maintainer", body="/ai-review start", **command) == (
        "start"
    )
    assert await handlers.handle_command(res, enqueuer, author="maintainer", body="/ai-review approve", **command) == (
        "resumed"
    )
    assert [r["source"] for r in enqueuer.resumed] == ["check_run", "comment"]
    assert control_res.paused == [True, False]
    assert control_res.audits == ["approval_denied", "command_denied", "repo_paused", "repo_resumed"]


# ---------------------------------------------------------------- operator CLI
@pytest.fixture
def cli_db(settings, monkeypatch) -> Any:
    from prreview.persistence import db

    engine = FakeEngine()
    monkeypatch.setattr(db, "make_engine", lambda _settings: engine)
    monkeypatch.setattr(db, "make_session_factory", lambda _engine: FakeSessions())
    configured = settings.model_copy(update={"audit_anchor_key": SecretStr("anchor-key")})
    monkeypatch.setattr(cli, "get_settings", lambda: configured)
    return SimpleNamespace(engine=engine, settings=configured)


def test_cli_audit_anchor_and_verify(cli_db, monkeypatch, capsys, tmp_path: Path):
    head = ChainReport(entries=4, valid=True, last_id=4, last_hash="a" * 64, last_ts="2026-11-08T00:00:00+00:00")
    reports = {"report": head, "verdict": "ok"}

    async def verify_chain(_s: Any, **kwargs: Any) -> ChainReport:
        reports["kwargs"] = kwargs
        return reports["report"]

    async def verify_anchor(*_: Any, **__: Any) -> str:
        return reports["verdict"]

    monkeypatch.setattr(audit, "verify_chain", verify_chain)
    monkeypatch.setattr(audit, "verify_anchor", verify_anchor)
    output = tmp_path / "anchor.json"
    assert cli.main(["audit-anchor", "--output", str(output)]) == 0
    anchor = json.loads(capsys.readouterr().out)
    assert anchor["id"] == 4 and anchor["signature"] and json.loads(output.read_text()) == anchor
    assert cli_db.engine.disposed

    assert cli.main(["audit-verify", "--anchor", str(output), "--from-anchor", output.read_text()]) == 0
    verified = json.loads(capsys.readouterr().out)
    assert verified["valid"] and verified["anchors"] == [{"id": 4, "result": "ok"}] and verified["from_anchor"] == "ok"
    assert reports["kwargs"]["start"].id == 4

    reports["verdict"] = "anchored entry 4 is missing"
    assert cli.main(["audit-verify", "--anchor", str(output)]) == 2
    assert not json.loads(capsys.readouterr().out)["valid"]

    unsigned = json.dumps(make_anchor(head).to_json())
    reports["verdict"] = "ok"
    assert cli.main(["audit-verify", "--from-anchor", unsigned]) == 2
    assert json.loads(capsys.readouterr().out)["from_anchor"] == "anchor is not signed"

    assert cli.main(["audit-anchor", "--id", "3"]) == 2
    assert "audit entry 3 not found" in capsys.readouterr().err
    reports["report"] = ChainReport(entries=0, valid=True)
    assert cli.main(["audit-anchor"]) == 2
    assert "no audit entries" in capsys.readouterr().err
    reports["report"] = ChainReport(entries=2, valid=False, first_broken_id=3, reason="hash mismatch")
    assert cli.main(["audit-anchor"]) == 2
    assert "hash mismatch" in capsys.readouterr().err


def test_cli_purge_runs_the_retention_purge(cli_db, monkeypatch, capsys):
    from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver

    from prreview.queue import app as queue_app_module
    from prreview.queue import maintenance

    seen: dict[str, Any] = {}

    class FakeQueueApp:
        job_manager = object()

        @asynccontextmanager
        async def open_async(self) -> AsyncIterator[Any]:
            yield self

    @asynccontextmanager
    async def from_conn_string(url: str) -> AsyncIterator[Any]:
        seen["url"] = url
        yield "saver"

    async def purge_expired_data(settings: Settings, sessions: Any, **kwargs: Any) -> dict[str, Any]:
        seen.update(kwargs)
        return {"dry_run": kwargs["dry_run"], "runs": 3}

    monkeypatch.setattr(queue_app_module, "build_app", lambda _settings: FakeQueueApp())
    monkeypatch.setattr(AsyncPostgresSaver, "from_conn_string", from_conn_string)
    monkeypatch.setattr(maintenance, "purge_expired_data", purge_expired_data)
    assert cli.main(["purge", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out) == {"dry_run": True, "runs": 3}
    assert seen["checkpointer"] == "saver" and seen["jobs"] is FakeQueueApp.job_manager
    assert seen["url"] == cli_db.settings.database_url and cli_db.engine.disposed


def test_cli_kill_switch_and_allowlist(cli_db, monkeypatch, capsys):
    settings_store: dict[str, Any] = {}
    audits: list[str] = []

    async def get_setting(_s: Any, key: str) -> dict[str, Any]:
        return settings_store.get(key, {})

    async def put_setting(_s: Any, key: str, value: dict[str, Any]) -> None:
        settings_store[key] = value

    async def set_allowlist(_s: Any, account: str, **_: Any) -> int:
        return 1 if account == "acme" else 0

    async def append_audit(_s: Any, event: str, *_: Any, **__: Any) -> None:
        audits.append(event)

    monkeypatch.setattr(repo, "get_setting", get_setting)
    monkeypatch.setattr(repo, "put_setting", put_setting)
    monkeypatch.setattr(repo, "set_allowlist", set_allowlist)
    monkeypatch.setattr(audit, "append_audit", append_audit)
    assert cli.main(["kill-switch", "status"]) == 0
    assert json.loads(capsys.readouterr().out) == {"enabled": False}
    assert cli.main(["kill-switch", "on"]) == 0 and settings_store["kill_switch"] == {"enabled": True}
    assert cli.main(["allowlist", "acme", "--quota", "5"]) == 0
    assert cli.main(["allowlist", "nobody", "--remove"]) == 1
    assert audits == ["kill_switch", "allowlist_updated", "allowlist_updated"]
