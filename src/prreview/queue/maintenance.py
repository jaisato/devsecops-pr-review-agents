"""Periodic maintenance: recover lost jobs, expire stale approvals and enforce data retention.

Plain async functions (testable without a worker); ``prreview.queue.tasks`` schedules them and the
``prreview purge`` command runs the retention purge on demand.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import timedelta
from typing import Any, Protocol

from procrastinate.jobs import Job, Status
from sqlalchemy import text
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
FINISHED_JOB_STATUSES = ("succeeded", "failed", "cancelled", "aborted")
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

    async def delete_old_jobs(
        self,
        nb_hours: int,
        queue: str | None = None,
        include_failed: bool | None = False,
        include_cancelled: bool | None = False,
        include_aborted: bool | None = False,
    ) -> None: ...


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


async def _count_old_jobs(session: AsyncSession, hours: int) -> int:
    """Mirror of Procrastinate's ``delete_old_jobs`` selection, for dry runs."""
    query = text(
        "SELECT count(*) FROM ("
        " SELECT DISTINCT ON (job.id) job.status, event.at AS latest_at"
        " FROM procrastinate_jobs job JOIN procrastinate_events event ON job.id = event.job_id"
        " ORDER BY job.id, event.at DESC"
        ") AS finished"
        " WHERE finished.status::text = ANY(:statuses) AND finished.latest_at < now() - make_interval(hours => :hours)"
    )
    return int(await session.scalar(query, {"statuses": list(FINISHED_JOB_STATUSES), "hours": hours}) or 0)


async def purge_expired_data(
    settings: Settings,
    sessions: async_sessionmaker[AsyncSession],
    *,
    checkpointer: Any,
    jobs: JobManager | None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Delete personal data past its retention period (``PRIVACY.md``); ``dry_run`` only counts."""
    now = utcnow()
    jobs_hours = settings.retention_jobs_days * 24
    report: dict[str, Any] = {"dry_run": dry_run}
    async with sessions.begin() as session:
        run_ids, report["findings"] = await repo.purge_runs(
            session, now - timedelta(days=settings.retention_runs_days), dry_run=dry_run
        )
        report["runs"] = len(run_ids)
        report["webhook_deliveries"] = await repo.purge_webhook_deliveries(
            session, now - timedelta(days=settings.retention_deliveries_days), dry_run=dry_run
        )
        report["uninstalled_installations"] = await repo.purge_uninstalled_installations(
            session, now - timedelta(days=settings.retention_uninstalled_days), dry_run=dry_run
        )
        report["audit_entries_due_for_archival"] = await repo.count_audit_entries_before(
            session, now - timedelta(days=settings.retention_audit_days)
        )
    async with sessions() as session:
        try:
            threads = sorted(set(run_ids) | set(await repo.finished_checkpoint_threads(session)))
        except Exception as exc:  # LangGraph tables missing (checkpointer never set up)
            log.warning("checkpoint_scan_failed", error=str(exc)[:200])
            threads = sorted(set(run_ids))
        report["checkpoint_threads"] = len(threads)
        try:
            report["queue_jobs"] = await _count_old_jobs(session, jobs_hours)
        except Exception as exc:  # Procrastinate schema missing
            log.warning("queue_job_count_failed", error=str(exc)[:200])
            report["queue_jobs"] = 0
    if dry_run:
        return report
    for thread_id in threads:
        await delete_checkpoints(checkpointer, thread_id)
    if jobs is not None and report["queue_jobs"]:
        try:
            # Finished jobs keep their arguments (comment bodies, logins) forever unless deleted.
            await jobs.delete_old_jobs(
                nb_hours=jobs_hours, include_failed=True, include_cancelled=True, include_aborted=True
            )
        except Exception as exc:
            log.warning("queue_job_purge_failed", error=str(exc)[:200])
            report["queue_jobs"] = 0
    return report
