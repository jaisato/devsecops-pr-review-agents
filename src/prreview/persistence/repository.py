"""Data access functions (thin, explicit SQL through the ORM)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from prreview.domain.models import Finding
from prreview.persistence.models import (
    AppSetting,
    AuditLog,
    FindingRecord,
    Installation,
    Repository,
    ReviewRun,
    WebhookDelivery,
    utcnow,
)

RUN_FIELDS = {c.name for c in ReviewRun.__table__.columns} - {"id", "created_at"}
TERMINAL = {"completed", "skipped", "discarded", "superseded", "failed", "expired"}


async def record_delivery(session: AsyncSession, delivery_id: str, event: str, action: str | None) -> bool:
    """Idempotency guard: returns False when GitHub re-delivers the same webhook."""
    stmt = (
        insert(WebhookDelivery)
        .values(delivery_id=delivery_id, event=event, action=action, received_at=utcnow())
        .on_conflict_do_nothing(index_elements=[WebhookDelivery.delivery_id])
        .returning(WebhookDelivery.delivery_id)
    )
    return (await session.execute(stmt)).scalar_one_or_none() is not None


async def forget_delivery(session: AsyncSession, delivery_id: str) -> None:
    await session.execute(delete(WebhookDelivery).where(WebhookDelivery.delivery_id == delivery_id))


async def set_delivery_outcome(session: AsyncSession, delivery_id: str, outcome: str) -> None:
    await session.execute(
        update(WebhookDelivery).where(WebhookDelivery.delivery_id == delivery_id).values(outcome=outcome[:80])
    )


async def upsert_installation(
    session: AsyncSession, installation_id: int, login: str, account_type: str, *, allowlisted: bool, daily_quota: int
) -> Installation:
    stmt = (
        insert(Installation)
        .values(
            id=installation_id,
            account_login=login,
            account_type=account_type,
            allowlisted=allowlisted,
            daily_quota=daily_quota,
        )
        .on_conflict_do_update(
            index_elements=[Installation.id],
            set_={"account_login": login, "account_type": account_type, "deleted_at": None, "updated_at": utcnow()},
        )
        .returning(Installation)
    )
    return (await session.execute(stmt)).scalar_one()


async def get_installation(session: AsyncSession, installation_id: int) -> Installation | None:
    return await session.get(Installation, installation_id)


async def mark_installation_deleted(session: AsyncSession, installation_id: int) -> None:
    await session.execute(update(Installation).where(Installation.id == installation_id).values(deleted_at=utcnow()))


async def set_allowlist(
    session: AsyncSession, login_or_id: str, *, allowlisted: bool, daily_quota: int | None = None
) -> int:
    condition = (
        Installation.id == int(login_or_id)
        if login_or_id.isdigit()
        else func.lower(Installation.account_login) == login_or_id.lower()
    )
    values: dict[str, Any] = {"allowlisted": allowlisted, "updated_at": utcnow()}
    if daily_quota is not None:
        values["daily_quota"] = daily_quota
    result = await session.execute(update(Installation).where(condition).values(**values))
    return result.rowcount or 0  # type: ignore[attr-defined]


async def upsert_repository(
    session: AsyncSession, repo_id: int, installation_id: int, full_name: str, private: bool
) -> None:
    stmt = (
        insert(Repository)
        .values(id=repo_id, installation_id=installation_id, full_name=full_name, private=private)
        .on_conflict_do_update(
            index_elements=[Repository.id],
            set_={"full_name": full_name, "private": private, "installation_id": installation_id},
        )
    )
    await session.execute(stmt)


async def ensure_repository(
    session: AsyncSession, repo_id: int, installation_id: int, full_name: str, private: bool
) -> None:
    """Record a repository that has no row yet, leaving an existing one as it is."""
    stmt = (
        insert(Repository)
        .values(id=repo_id, installation_id=installation_id, full_name=full_name, private=private)
        .on_conflict_do_nothing(index_elements=[Repository.id])
    )
    await session.execute(stmt)


async def set_repo_paused(session: AsyncSession, repo_id: int, paused: bool) -> None:
    await session.execute(update(Repository).where(Repository.id == repo_id).values(paused=paused))


async def is_repo_paused(session: AsyncSession, repo_id: int) -> bool:
    return bool(await session.scalar(select(Repository.paused).where(Repository.id == repo_id)))


async def runs_today(session: AsyncSession, installation_id: int) -> int:
    start = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    stmt = (
        select(func.count())
        .select_from(ReviewRun)
        .where(
            ReviewRun.installation_id == installation_id,
            ReviewRun.created_at >= start,
            ReviewRun.status.notin_(["skipped", "rejected"]),
        )
    )
    return int(await session.scalar(stmt) or 0)


async def monthly_cost(session: AsyncSession) -> float:
    now = datetime.now(UTC)
    start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    return float(
        await session.scalar(
            select(func.coalesce(func.sum(ReviewRun.cost_usd), 0.0)).where(ReviewRun.created_at >= start)
        )
        or 0.0
    )


async def create_run(session: AsyncSession, **fields: Any) -> ReviewRun:
    run = ReviewRun(**fields)
    session.add(run)
    await session.flush()
    return run


async def update_run(session: AsyncSession, run_id: str, **fields: Any) -> None:
    values = {k: v for k, v in fields.items() if k in RUN_FIELDS}
    if values.get("status") in TERMINAL:
        values.setdefault("completed_at", utcnow())
    if values:
        await session.execute(update(ReviewRun).where(ReviewRun.id == run_id).values(**values, updated_at=utcnow()))


async def add_run_usage(
    session: AsyncSession,
    run_id: str,
    *,
    cost_usd: float,
    input_tokens: int,
    output_tokens: int,
    usage: list[dict[str, Any]],
    latency_s: float | None = None,
) -> None:
    """Accumulate LLM spend: a run is billed once per phase (review, then resume after an approval)."""
    run = await session.get(ReviewRun, run_id, with_for_update=True, populate_existing=True)
    if run is None:
        return
    run.cost_usd = round((run.cost_usd or 0.0) + cost_usd, 6)
    run.input_tokens = (run.input_tokens or 0) + input_tokens
    run.output_tokens = (run.output_tokens or 0) + output_tokens
    run.usage = [*(run.usage or []), *usage]
    if latency_s is not None:
        run.latency_s = latency_s
    run.updated_at = utcnow()
    await session.flush()


async def get_run(session: AsyncSession, run_id: str) -> ReviewRun | None:
    return await session.get(ReviewRun, run_id)


async def awaiting_run(session: AsyncSession, repo_id: int, pr_number: int) -> ReviewRun | None:
    stmt = (
        select(ReviewRun)
        .where(ReviewRun.repo_id == repo_id, ReviewRun.pr_number == pr_number, ReviewRun.status == "awaiting_approval")
        .order_by(ReviewRun.created_at.desc())
        .limit(1)
    )
    return (await session.scalars(stmt)).first()


async def run_by_check_run(session: AsyncSession, check_run_id: int) -> ReviewRun | None:
    return (await session.scalars(select(ReviewRun).where(ReviewRun.check_run_id == check_run_id).limit(1))).first()


async def stale_awaiting_runs(session: AsyncSession, before: datetime, limit: int = 500) -> list[ReviewRun]:
    stmt = (
        select(ReviewRun)
        .where(ReviewRun.status == "awaiting_approval", ReviewRun.updated_at < before)
        .order_by(ReviewRun.updated_at)
        .limit(limit)
    )
    return list((await session.scalars(stmt)).all())


async def privatize_repository(session: AsyncSession, repo_id: int) -> list[str]:
    """Hide every run of a repository that turned private; returns the trace ids that were public."""
    await session.execute(update(Repository).where(Repository.id == repo_id).values(private=True))
    result = await session.execute(
        update(ReviewRun)
        .where(ReviewRun.repo_id == repo_id, ReviewRun.public.is_(True))
        .values(public=False, updated_at=utcnow())
        .returning(ReviewRun.trace_id)
    )
    return [trace_id for trace_id in result.scalars().all() if trace_id]


async def replace_findings(session: AsyncSession, run_id: str, findings: list[Finding]) -> None:
    await session.execute(delete(FindingRecord).where(FindingRecord.run_id == run_id))
    for f in findings:
        session.add(
            FindingRecord(
                run_id=run_id,
                finding_id=f.id,
                fingerprint=f.fingerprint,
                source=f.source.value,
                tool=f.tool,
                rule_id=f.rule_id,
                title=f.title,
                severity=f.severity.value,
                confidence=f.confidence,
                cwe=f.cwe,
                owasp=f.owasp,
                path=f.location.path,
                start_line=f.location.start_line,
                end_line=f.location.end_line,
                evidence=[e.model_dump(mode="json") for e in f.evidence],
                needs_verification=f.needs_verification,
            )
        )


async def finding_by_fingerprint(session: AsyncSession, repo_id: int, fingerprint: str) -> FindingRecord | None:
    """Most recent finding with this fingerprint in a repository (what ``/ai-review dismiss`` refers to)."""
    stmt = (
        select(FindingRecord)
        .join(ReviewRun, ReviewRun.id == FindingRecord.run_id)
        .where(ReviewRun.repo_id == repo_id, FindingRecord.fingerprint == fingerprint)
        .order_by(FindingRecord.id.desc())
        .limit(1)
    )
    return (await session.scalars(stmt)).first()


async def get_setting(session: AsyncSession, key: str) -> dict[str, Any]:
    row = await session.get(AppSetting, key)
    return dict(row.value) if row else {}


async def put_setting(session: AsyncSession, key: str, value: dict[str, Any]) -> None:
    stmt = (
        insert(AppSetting)
        .values(key=key, value=value)
        .on_conflict_do_update(index_elements=[AppSetting.key], set_={"value": value, "updated_at": utcnow()})
    )
    await session.execute(stmt)


async def dashboard_stats(session: AsyncSession, days: int = 30) -> dict[str, Any]:
    since = datetime.now(UTC) - timedelta(days=days)
    runs = (await session.scalars(select(ReviewRun).where(ReviewRun.created_at >= since))).all()
    done = [r for r in runs if r.status == "completed"]
    latencies = sorted(r.latency_s for r in done if r.latency_s is not None)
    costs = sorted(r.cost_usd for r in done)
    severity_rows = (
        await session.execute(
            select(FindingRecord.severity, func.count())
            .join(ReviewRun, ReviewRun.id == FindingRecord.run_id)
            .where(ReviewRun.created_at >= since)
            .group_by(FindingRecord.severity)
        )
    ).all()

    def pct(values: list[float], q: float) -> float | None:
        if not values:
            return None
        return round(values[min(len(values) - 1, int(q * (len(values) - 1) + 0.5))], 4)

    return {
        "days": days,
        "runs": len(runs),
        "completed": len(done),
        "awaiting_approval": sum(1 for r in runs if r.status == "awaiting_approval"),
        "repositories": len({r.repo_id for r in runs}),
        "findings_by_severity": {sev: int(n) for sev, n in severity_rows},
        "latency_p50_s": pct(latencies, 0.5),
        "latency_p95_s": pct(latencies, 0.95),
        "cost_p50_usd": pct(costs, 0.5),
        "cost_p95_usd": pct(costs, 0.95),
        "cost_total_usd": round(sum(costs), 4),
    }


async def recent_public_runs(session: AsyncSession, limit: int = 20) -> list[ReviewRun]:
    stmt = select(ReviewRun).where(ReviewRun.public.is_(True)).order_by(ReviewRun.created_at.desc()).limit(limit)
    return list((await session.scalars(stmt)).all())


async def findings_for_run(session: AsyncSession, run_id: str) -> list[FindingRecord]:
    stmt = select(FindingRecord).where(FindingRecord.run_id == run_id).order_by(FindingRecord.id)
    return list((await session.scalars(stmt)).all())


# ---------------------------------------------------------------- retention (GDPR Art. 5(1)(e))
async def _count_or_delete(session: AsyncSession, model: Any, condition: Any, *, dry_run: bool) -> int:
    if dry_run:
        return int(await session.scalar(select(func.count()).select_from(model).where(condition)) or 0)
    result = await session.execute(delete(model).where(condition))
    return int(result.rowcount or 0)  # type: ignore[attr-defined]


async def purge_runs(session: AsyncSession, before: datetime, *, dry_run: bool) -> tuple[list[str], int]:
    """Runs created before ``before`` with their findings (FK cascade); returns the run ids and the findings count."""
    findings = await session.scalar(
        select(func.count())
        .select_from(FindingRecord)
        .join(ReviewRun, ReviewRun.id == FindingRecord.run_id)
        .where(ReviewRun.created_at < before)
    )
    if dry_run:
        ids = (await session.scalars(select(ReviewRun.id).where(ReviewRun.created_at < before))).all()
    else:
        ids = (
            (await session.execute(delete(ReviewRun).where(ReviewRun.created_at < before).returning(ReviewRun.id)))
            .scalars()
            .all()
        )
    return list(ids), int(findings or 0)


async def purge_webhook_deliveries(session: AsyncSession, before: datetime, *, dry_run: bool) -> int:
    return await _count_or_delete(session, WebhookDelivery, WebhookDelivery.received_at < before, dry_run=dry_run)


async def purge_uninstalled_installations(session: AsyncSession, before: datetime, *, dry_run: bool) -> int:
    """Account logins of uninstalled installations (their repositories go with them through the FK cascade)."""
    condition = Installation.deleted_at.is_not(None) & (Installation.deleted_at < before)
    return await _count_or_delete(session, Installation, condition, dry_run=dry_run)


async def count_audit_entries_before(session: AsyncSession, before: datetime) -> int:
    """The application cannot delete audit entries (append-only); archival is an operator procedure."""
    return int(await session.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.ts < before)) or 0)


async def finished_checkpoint_threads(session: AsyncSession) -> list[str]:
    """LangGraph threads (thread id = run id) whose run is final or no longer exists."""
    rows = await session.execute(
        text(
            "SELECT DISTINCT c.thread_id FROM checkpoints c "
            "LEFT JOIN review_runs r ON r.id = c.thread_id "
            "WHERE r.id IS NULL OR r.status = ANY(:final)"
        ),
        {"final": sorted(TERMINAL)},
    )
    return [str(thread_id) for thread_id in rows.scalars().all()]
