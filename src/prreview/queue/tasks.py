"""Procrastinate tasks: thin wrappers around ``prreview.queue.handlers`` and ``prreview.queue.maintenance``."""

from __future__ import annotations

from typing import Any

from procrastinate import JobContext

from prreview.logging import get_logger
from prreview.queue import handlers, maintenance
from prreview.queue.admission import ProcrastinateEnqueuer
from prreview.queue.app import CONTROL_QUEUE, MAINTENANCE_QUEUE, REVIEW_QUEUE, app
from prreview.queue.resources import get_resources

log = get_logger(__name__)


@app.task(name="review_pull_request", queue=REVIEW_QUEUE, retry=False)
async def review_pull_request(
    *,
    run_id: str,
    installation_id: int,
    repo_id: int,
    owner: str,
    repo_name: str,
    number: int,
    head_sha: str,
    private: bool = True,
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
        private=private,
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


# Maintenance: the periodic deferrer runs inside every worker; the database deduplicates each tick.
@app.periodic(cron="*/5 * * * *", periodic_id="recover-stalled-jobs")
@app.task(
    name="recover_stalled_jobs",
    queue=MAINTENANCE_QUEUE,
    lock="maintenance-stalled",
    queueing_lock="maintenance-stalled",
    retry=False,
    pass_context=True,
)
async def recover_stalled_jobs(context: JobContext, timestamp: int) -> None:
    res = await get_resources()
    outcome = await maintenance.recover_stalled_jobs(
        res.settings, res.sessions, res.github, res.graph.checkpointer, context.app.job_manager
    )
    log.info("stalled_jobs_checked", **outcome)


@app.periodic(cron="7 * * * *", periodic_id="expire-stale-approvals")
@app.task(
    name="expire_stale_approvals",
    queue=MAINTENANCE_QUEUE,
    lock="maintenance-approvals",
    queueing_lock="maintenance-approvals",
    retry=False,
)
async def expire_stale_approvals(timestamp: int) -> None:
    res = await get_resources()
    expired = await maintenance.expire_stale_approvals(res.settings, res.sessions, res.github, res.graph.checkpointer)
    log.info("stale_approvals_expired", runs=expired)


@app.periodic(cron="23 3 * * *", periodic_id="purge-expired-data")
@app.task(
    name="purge_expired_data",
    queue=MAINTENANCE_QUEUE,
    lock="maintenance-retention",
    queueing_lock="maintenance-retention",
    retry=False,
    pass_context=True,
)
async def purge_expired_data(context: JobContext, timestamp: int) -> None:
    res = await get_resources()
    report = await maintenance.purge_expired_data(
        res.settings, res.sessions, checkpointer=res.graph.checkpointer, jobs=context.app.job_manager
    )
    log.info("retention_purge", **report)
