"""Procrastinate tasks: thin wrappers around ``prreview.queue.handlers``."""

from __future__ import annotations

from typing import Any

from prreview.logging import get_logger
from prreview.queue import handlers
from prreview.queue.admission import ProcrastinateEnqueuer
from prreview.queue.app import CONTROL_QUEUE, REVIEW_QUEUE, app
from prreview.queue.resources import get_resources

log = get_logger(__name__)


@app.task(name="review_pull_request", queue=REVIEW_QUEUE, retry=False)
async def review_pull_request(
    *, run_id: str, installation_id: int, repo_id: int, owner: str, repo_name: str, number: int, head_sha: str
) -> None:
    res = await get_resources()
    await handlers.handle_review(
        res,
        run_id=run_id,
        installation_id=installation_id,
        repo_id=repo_id,
        owner=owner,
        repo_name=repo_name,
        number=number,
        head_sha=head_sha,
    )


@app.task(name="resume_pull_request_review", queue=REVIEW_QUEUE, retry=False)
async def resume_pull_request_review(*, run_id: str, interrupt_id: str, action: str, actor: str, source: str) -> None:
    res = await get_resources()
    await handlers.handle_resume(
        res, run_id=run_id, interrupt_id=interrupt_id, action=action, actor=actor, source=source
    )


@app.task(name="check_run_action", queue=CONTROL_QUEUE, retry=2)
async def check_run_action(**kwargs: Any) -> None:
    res = await get_resources()
    outcome = await handlers.handle_check_action(res, ProcrastinateEnqueuer(res.sessions, res.settings), **kwargs)
    log.info("check_run_action", outcome=outcome)


@app.task(name="pr_command", queue=CONTROL_QUEUE, retry=2)
async def pr_command(**kwargs: Any) -> None:
    res = await get_resources()
    outcome = await handlers.handle_command(res, ProcrastinateEnqueuer(res.sessions, res.settings), **kwargs)
    log.info("pr_command", outcome=outcome)
