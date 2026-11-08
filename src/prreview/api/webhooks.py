"""GitHub webhook endpoint: verify, de-duplicate, admit, enqueue - and answer fast."""

from __future__ import annotations

import json
from typing import Any, Protocol

from fastapi import APIRouter, Header, HTTPException, Request
from fastapi.responses import JSONResponse

from prreview.config import Settings
from prreview.github.commands import parse_command
from prreview.github.webhook_security import verify_signature
from prreview.logging import get_logger
from prreview.persistence import repository as repo
from prreview.persistence.audit import append_audit

log = get_logger(__name__)
router = APIRouter()

MAX_BODY_BYTES = 10 * 1024 * 1024
PR_ACTIONS = {"opened", "synchronize", "reopened", "ready_for_review"}


class ControlDispatcher(Protocol):
    async def check_action(self, **kwargs: Any) -> None: ...

    async def command(self, **kwargs: Any) -> None: ...


class ProcrastinateControl:
    async def check_action(self, **kwargs: Any) -> None:
        from prreview.queue.tasks import check_run_action

        await check_run_action.defer_async(**kwargs)

    async def command(self, **kwargs: Any) -> None:
        from prreview.queue.tasks import pr_command

        await pr_command.defer_async(**kwargs)


def _accepted(status: str, **extra: Any) -> JSONResponse:
    return JSONResponse({"status": status, **extra}, status_code=202)


async def _read_capped_body(request: Request) -> bytes:
    """Read an unauthenticated body without ever buffering more than ``MAX_BODY_BYTES``."""
    declared = request.headers.get("content-length")
    if declared is not None:
        if not (declared.isascii() and declared.isdigit()):
            raise HTTPException(status_code=400, detail="invalid Content-Length")
        if len(declared) > 12 or int(declared) > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="payload too large")
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="payload too large")
    return bytes(body)


@router.post("/webhooks/github")
async def github_webhook(
    request: Request,
    x_github_event: str = Header(default=""),
    x_github_delivery: str = Header(default=""),
    x_hub_signature_256: str | None = Header(default=None),
) -> JSONResponse:
    settings: Settings = request.app.state.settings
    body = await _read_capped_body(request)
    if not verify_signature(settings.github_webhook_secret.get_secret_value(), body, x_hub_signature_256):
        log.warning("webhook_bad_signature", delivery=x_github_delivery)
        raise HTTPException(status_code=401, detail="invalid signature")
    if not x_github_delivery or not x_github_event:
        raise HTTPException(status_code=400, detail="missing GitHub headers")
    try:
        payload: dict[str, Any] = json.loads(body)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail="invalid JSON") from exc

    action = payload.get("action")
    sessions = request.app.state.sessions
    async with sessions.begin() as session:
        if not await repo.record_delivery(session, x_github_delivery, x_github_event, action):
            return _accepted("duplicate")

    handler = _HANDLERS.get(x_github_event)
    try:
        outcome = "ignored" if handler is None else await handler(request, payload)
    except Exception:
        # Release the idempotency key so GitHub's redelivery of this event is processed.
        async with sessions.begin() as session:
            await repo.forget_delivery(session, x_github_delivery)
        log.exception("webhook_dispatch_failed", delivery=x_github_delivery, event_name=x_github_event)
        raise
    async with sessions.begin() as session:
        await repo.set_delivery_outcome(session, x_github_delivery, outcome)
    log.info("webhook_processed", event_name=x_github_event, action=action, outcome=outcome, delivery=x_github_delivery)
    return _accepted(outcome)


async def _on_ping(request: Request, payload: dict[str, Any]) -> str:
    return "pong"


async def _on_installation(request: Request, payload: dict[str, Any]) -> str:
    settings: Settings = request.app.state.settings
    installation = payload.get("installation") or {}
    account = installation.get("account") or {}
    login = str(account.get("login", "unknown"))
    action = payload.get("action")
    async with request.app.state.sessions.begin() as session:
        if action == "deleted":
            await repo.mark_installation_deleted(session, int(installation["id"]))
        elif action in ("created", "unsuspend", "new_permissions_accepted"):
            await repo.upsert_installation(
                session,
                int(installation["id"]),
                login,
                str(account.get("type", "User")),
                allowlisted=login.lower() in settings.bootstrap_allowlist,
                daily_quota=settings.default_daily_quota,
            )
        await append_audit(
            session, f"installation_{action}", {"installation_id": installation.get("id"), "account": login}
        )
    return f"installation {action}"


async def _on_pull_request(request: Request, payload: dict[str, Any]) -> str:
    if payload.get("action") not in PR_ACTIONS:
        return "ignored action"
    pr = payload["pull_request"]
    repository = payload["repository"]
    settings: Settings = request.app.state.settings
    if pr.get("draft") and not settings.review_drafts:
        return "draft"
    queued = await request.app.state.enqueuer.review(
        installation_id=int(payload["installation"]["id"]),
        repo_id=int(repository["id"]),
        owner=repository["owner"]["login"],
        repo_name=repository["name"],
        number=int(pr["number"]),
        head_sha=pr["head"]["sha"],
        trigger=f"pull_request.{payload['action']}",
        private=bool(repository.get("private", True)),
        account_login=repository["owner"]["login"],
    )
    return "queued" if queued else "not admitted"


async def _on_check_run(request: Request, payload: dict[str, Any]) -> str:
    check_run = payload.get("check_run") or {}
    app_info = check_run.get("app") or {}
    settings: Settings = request.app.state.settings
    if settings.github_app_id and app_info.get("id") and int(app_info["id"]) != settings.github_app_id:
        return "other app"
    repository = payload["repository"]
    if payload.get("action") == "requested_action":
        await request.app.state.control.check_action(
            installation_id=int(payload["installation"]["id"]),
            owner=repository["owner"]["login"],
            repo_name=repository["name"],
            check_run_id=int(check_run["id"]),
            identifier=str((payload.get("requested_action") or {}).get("identifier", "")),
            actor=str((payload.get("sender") or {}).get("login", "")),
        )
        return "action dispatched"
    if payload.get("action") == "rerequested":
        prs = check_run.get("pull_requests") or []
        if not prs:
            return "no pull request"
        queued = await request.app.state.enqueuer.review(
            installation_id=int(payload["installation"]["id"]),
            repo_id=int(repository["id"]),
            owner=repository["owner"]["login"],
            repo_name=repository["name"],
            number=int(prs[0]["number"]),
            head_sha=str(check_run.get("head_sha", "")),
            trigger="check_run.rerequested",
            private=bool(repository.get("private", True)),
        )
        return "queued" if queued else "not admitted"
    return "ignored action"


async def _on_issue_comment(request: Request, payload: dict[str, Any]) -> str:
    if payload.get("action") != "created":
        return "ignored action"
    issue = payload.get("issue") or {}
    comment = payload.get("comment") or {}
    if "pull_request" not in issue or parse_command(comment.get("body")) is None:
        return "not a command"
    if (comment.get("user") or {}).get("type") == "Bot":
        return "bot comment"
    repository = payload["repository"]
    await request.app.state.control.command(
        installation_id=int(payload["installation"]["id"]),
        repo_id=int(repository["id"]),
        owner=repository["owner"]["login"],
        repo_name=repository["name"],
        number=int(issue["number"]),
        author=str((comment.get("user") or {}).get("login", "")),
        body=str(comment.get("body", ""))[:2000],
        private=bool(repository.get("private", True)),
    )
    return "command dispatched"


async def _on_repository(request: Request, payload: dict[str, Any]) -> str:
    """Hide a repository's runs as soon as it turns private (``publicized`` changes nothing automatically)."""
    if payload.get("action") != "privatized":
        return "ignored action"
    repository = payload.get("repository") or {}
    repo_id = int(repository["id"])
    async with request.app.state.sessions.begin() as session:
        trace_ids = await repo.privatize_repository(session, repo_id)
        # Langfuse cannot unpublish a trace through its SDK: the ids let an operator unpublish or delete them.
        await append_audit(
            session,
            "repository_privatized",
            {"repo": repository.get("full_name"), "repo_id": repo_id, "public_trace_ids": trace_ids},
        )
    if trace_ids:
        log.warning("public_traces_need_unpublishing", repo_id=repo_id, traces=len(trace_ids))
    return "privatized"


_HANDLERS = {
    "ping": _on_ping,
    "installation": _on_installation,
    "pull_request": _on_pull_request,
    "check_run": _on_check_run,
    "issue_comment": _on_issue_comment,
    "repository": _on_repository,
}
