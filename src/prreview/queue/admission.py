"""Admission control (allowlist, daily quota, kill switch) and the queue-backed enqueuer."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from procrastinate.exceptions import AlreadyEnqueued
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from prreview.config import Settings
from prreview.persistence import repository as repo
from prreview.persistence.audit import append_audit
from prreview.persistence.models import Installation

QUOTA_LOCK_NAMESPACE = 0x5155  # "QU"


@dataclass(frozen=True)
class Admission:
    admitted: bool
    reason: str
    run_id: str | None = None


async def ensure_installation(
    session: AsyncSession, settings: Settings, installation_id: int, account_login: str
) -> Installation:
    installation = await repo.get_installation(session, installation_id)
    if installation is not None:
        return installation
    return await repo.upsert_installation(
        session,
        installation_id,
        account_login or "unknown",
        "User",
        allowlisted=account_login.lower() in settings.bootstrap_allowlist,
        daily_quota=settings.default_daily_quota,
    )


async def record_repository(
    session: AsyncSession,
    settings: Settings,
    *,
    installation_id: int,
    account_login: str,
    repo_id: int,
    repo_full_name: str,
    private: bool,
) -> None:
    """Make sure a repository has a row: they are otherwise created when the first review is admitted."""
    await ensure_installation(session, settings, installation_id, account_login)
    await repo.ensure_repository(session, repo_id, installation_id, repo_full_name, private)


async def admit_review(
    session: AsyncSession,
    settings: Settings,
    *,
    installation_id: int,
    account_login: str,
    repo_id: int,
    repo_full_name: str,
    number: int,
    head_sha: str,
    private: bool,
    trigger: str,
) -> Admission:
    kill = (await repo.get_setting(session, "kill_switch")).get("enabled", False)
    if settings.kill_switch or kill:
        return Admission(False, "global kill switch")
    # Serialise admissions per installation so concurrent webhooks cannot overshoot the daily quota.
    await session.execute(
        text("SELECT pg_advisory_xact_lock(:ns, :key)"),
        {"ns": QUOTA_LOCK_NAMESPACE, "key": installation_id % 2_147_483_647},
    )
    installation = await ensure_installation(session, settings, installation_id, account_login)
    if installation.suspended or installation.deleted_at is not None:
        return Admission(False, "installation suspended")
    if not installation.allowlisted:
        return Admission(False, "installation not allowlisted")
    if await repo.is_repo_paused(session, repo_id):
        return Admission(False, "repository paused")
    if await repo.runs_today(session, installation_id) >= installation.daily_quota:
        await append_audit(session, "quota_exhausted", {"installation_id": installation_id, "repo": repo_full_name})
        return Admission(False, "daily quota exhausted")
    await repo.upsert_repository(session, repo_id, installation_id, repo_full_name, private)
    run_id = f"run_{uuid.uuid4().hex[:24]}"
    await repo.create_run(
        session,
        id=run_id,
        installation_id=installation_id,
        repo_id=repo_id,
        repo_full_name=repo_full_name,
        pr_number=number,
        head_sha=head_sha,
        public=not private,
        trigger=trigger,
        status="queued",
    )
    return Admission(True, "queued", run_id)


class ProcrastinateEnqueuer:
    def __init__(self, sessions: async_sessionmaker[AsyncSession], settings: Settings) -> None:
        self.sessions = sessions
        self.settings = settings

    async def review(
        self,
        *,
        installation_id: int,
        repo_id: int,
        owner: str,
        repo_name: str,
        number: int,
        head_sha: str,
        trigger: str = "pull_request",
        private: bool = True,
        account_login: str = "",
    ) -> bool:
        from prreview.queue.tasks import review_pull_request

        async with self.sessions.begin() as session:
            admission = await admit_review(
                session,
                self.settings,
                installation_id=installation_id,
                account_login=account_login or owner,
                repo_id=repo_id,
                repo_full_name=f"{owner}/{repo_name}",
                number=number,
                head_sha=head_sha,
                private=private,
                trigger=trigger,
            )
        if not admission.admitted or admission.run_id is None:
            return False
        lock = f"review-{repo_id}-{number}"
        try:
            await review_pull_request.configure(lock=lock, queueing_lock=lock).defer_async(
                run_id=admission.run_id,
                installation_id=installation_id,
                repo_id=repo_id,
                owner=owner,
                repo_name=repo_name,
                number=number,
                head_sha=head_sha,
                private=private,
            )
        except AlreadyEnqueued:
            async with self.sessions.begin() as session:
                await repo.update_run(
                    session, admission.run_id, status="skipped", skip_reason="coalesced with an already queued review"
                )
            return False
        except Exception as exc:
            # The run row is already committed: close it so it frees its quota slot and a redelivery starts afresh.
            async with self.sessions.begin() as session:
                await repo.update_run(
                    session,
                    admission.run_id,
                    status="skipped",
                    skip_reason="enqueue failed",
                    error=f"{exc.__class__.__name__}: {str(exc)[:300]}",
                )
            raise
        return True

    async def resume(self, **kwargs: Any) -> None:
        from prreview.queue.tasks import resume_pull_request_review

        await resume_pull_request_review.configure(lock=f"resume-{kwargs['run_id']}").defer_async(**kwargs)
