"""Postgres-backed implementation of the graph's ``ReviewRecorder`` hooks."""

from __future__ import annotations

from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from prreview.domain.models import Finding, PullRequestRef
from prreview.persistence import repository as repo
from prreview.persistence.audit import append_audit


class DbRecorder:
    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        self.sessions = sessions

    async def run_started(self, run_id: str, pr: PullRequestRef, thread_id: str) -> None:
        async with self.sessions.begin() as session:
            await repo.upsert_repository(session, pr.repo_id, pr.installation_id, pr.full_name, pr.private)
            await repo.update_run(
                session,
                run_id,
                head_sha=pr.head_sha,
                base_sha=pr.base_sha,
                public=not pr.private,
                status="running",
            )

    async def run_updated(self, run_id: str, **fields: Any) -> None:
        async with self.sessions.begin() as session:
            await repo.update_run(session, run_id, **fields)

    async def findings(self, run_id: str, findings: list[Finding]) -> None:
        counts: dict[str, int] = {}
        for f in findings:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
        async with self.sessions.begin() as session:
            await repo.replace_findings(session, run_id, findings)
            await repo.update_run(session, run_id, counts=counts)

    async def audit(
        self, event: str, payload: dict[str, Any], *, run_id: str | None = None, actor: str = "system"
    ) -> None:
        async with self.sessions.begin() as session:
            await append_audit(session, event, payload, run_id=run_id, actor=actor)

    async def is_paused(self, repo_id: int) -> bool:
        async with self.sessions() as session:
            return await repo.is_repo_paused(session, repo_id)

    async def kill_switch_enabled(self) -> bool:
        async with self.sessions() as session:
            return bool((await repo.get_setting(session, "kill_switch")).get("enabled", False))
