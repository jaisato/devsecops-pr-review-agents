"""Periodic maintenance: recover lost jobs and expire stale approvals.

Plain async functions (testable without a worker) scheduled by ``prreview.queue.tasks``.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import timedelta
from typing import Any, Protocol

from procrastinate.jobs import Job, Status
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from prreview.config import Settings
from prreview.github.gateway import GitHubGatewayFactory
from prreview.logging import get_logger
from prreview.persistence import repository as repo
from prreview.persistence.audit import append_audit
from prreview.persistence.models import ReviewRun, utcnow
from prreview.queue.handlers import delete_checkpoints

log = get_logger(__name__)

REVIEW_TASKS = frozenset({"review_pull_request", "resume_pull_request_review"})
LOST_SUMMARY = (
    "The worker running this review stopped unexpectedly (for example it ran out of memory); no results were "
    "published. Re-run this check or comment `/ai-review rerun` to review the pull request again."
)


class JobManager(Protocol):
    """The subset of ``procrastinate.manager.JobManager`` used here."""

    async def get_stalled_jobs(
        self,
        nb_seconds: int | None = None,
        queue: str | None = None,
        task_name: str | None = None,
        seconds_since_heartbeat: float = 30,
    ) -> Iterable[Job]: ...

    async def finish_job_by_id_async(self, job_id: int, status: Status, delete_job: bool) -> None: ...


async def close_run(
    sessions: async_sessionmaker[AsyncSession],
    github: GitHubGatewayFactory,
    checkpointer: Any,
    run: ReviewRun,
    *,
    status: str,
    title: str,
    summary: str,
    audit_event: str,
    error: str | None = None,
) -> None:
    """Finalise a run outside the graph: status, audit entry, check run and checkpoint purge."""
    async with sessions.begin() as session:
        await repo.update_run(session, run.id, status=status, error=error)
        await append_audit(session, audit_event, {"previous_status": run.status}, run_id=run.id)
    if run.check_run_id:
        owner, _, name = run.repo_full_name.partition("/")
        try:
            await github.for_installation(run.installation_id).update_check_run(
                owner,
                name,
                run.check_run_id,
                {
                    "status": "completed",
                    "conclusion": "neutral",
                    "output": {"title": title, "summary": summary},
                    "actions": [],
                },
            )
        except Exception as exc:
            log.warning("check_run_close_failed", run_id=run.id, error=str(exc)[:200])
    await delete_checkpoints(checkpointer, run.id)


async def recover_stalled_jobs(
    settings: Settings,
    sessions: async_sessionmaker[AsyncSession],
    github: GitHubGatewayFactory,
    checkpointer: Any,
    jobs: JobManager,
) -> dict[str, int]:
    """Release the queue locks of jobs whose worker died (SIGKILL, OOM) and fail their review runs.

    Procrastinate never starts a job while another job with the same lock is ``doing``, so a review killed
    mid-run would otherwise block every later review of that pull request.
    """
    stalled = list(await jobs.get_stalled_jobs(seconds_since_heartbeat=settings.stalled_job_after_s))
    recovered = runs_failed = 0
    for job in stalled:
        if job.id is None:
            continue
        try:
            await jobs.finish_job_by_id_async(job_id=job.id, status=Status.FAILED, delete_job=False)
        except Exception as exc:  # finished in the meantime: its worker was alive after all
            log.info("stalled_job_already_finished", job_id=job.id, error=str(exc)[:200])
            continue
        recovered += 1
        log.warning("stalled_job_failed", job_id=job.id, task=job.task_name, lock=job.lock)
        run_id = job.task_kwargs.get("run_id")
        if job.task_name not in REVIEW_TASKS or not run_id:
            continue
        async with sessions() as session:
            run = await repo.get_run(session, str(run_id))
        if run is None or run.status in repo.TERMINAL:
            continue
        await close_run(
            sessions,
            github,
            checkpointer,
            run,
            status="failed",
            title="Review interrupted",
            summary=LOST_SUMMARY,
            audit_event="review_failed",
            error="worker lost: the job stopped sending heartbeats",
        )
        runs_failed += 1
    return {"stalled": len(stalled), "recovered": recovered, "runs_failed": runs_failed}


async def expire_stale_approvals(
    settings: Settings,
    sessions: async_sessionmaker[AsyncSession],
    github: GitHubGatewayFactory,
    checkpointer: Any,
) -> int:
    """Runs nobody approved or discarded within the TTL (PR closed, superseded, forgotten) keep file contents in
    their checkpoints; expire them, close their check runs and purge the checkpoints."""
    days = settings.approval_ttl_days
    async with sessions() as session:
        runs = await repo.stale_awaiting_runs(session, utcnow() - timedelta(days=days))
    for run in runs:
        await close_run(
            sessions,
            github,
            checkpointer,
            run,
            status="expired",
            title="Approval request expired",
            summary=(
                f"No maintainer approved or discarded this review within {days} days, so nothing was published. "
                "Comment `/ai-review rerun` to review the latest commit again."
            ),
            audit_event="approval_expired",
        )
    return len(runs)
