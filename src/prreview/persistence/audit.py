"""Hash-chained audit log: tamper-evident record of every decision (EU AI Act Art. 12)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from prreview.guardrails.redact import redact_text
from prreview.persistence.models import AuditLog, utcnow

GENESIS = "0" * 64
AUDIT_LOCK_KEY = 0x5052_5245  # "PRRE" - serialises appends so the chain has no forks


def _scrub(value: Any) -> Any:
    if isinstance(value, str):
        return redact_text(value)[:2000]
    if isinstance(value, dict):
        return {str(k): _scrub(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_scrub(v) for v in value][:200]
    return value


def canonical(ts: datetime, run_id: str | None, actor: str, event: str, payload: dict[str, Any]) -> str:
    return json.dumps(
        {
            "ts": ts.astimezone(UTC).isoformat(timespec="microseconds"),
            "run_id": run_id,
            "actor": actor,
            "event": event,
            "payload": payload,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


def chain_hash(prev_hash: str, body: str) -> str:
    return hashlib.sha256(f"{prev_hash}|{body}".encode()).hexdigest()


async def append_audit(
    session: AsyncSession, event: str, payload: dict[str, Any], *, run_id: str | None = None, actor: str = "system"
) -> AuditLog:
    await session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": AUDIT_LOCK_KEY})
    prev = await session.scalar(select(AuditLog.hash).order_by(AuditLog.id.desc()).limit(1))
    ts = utcnow()
    clean = _scrub(payload)
    entry = AuditLog(
        ts=ts,
        run_id=run_id,
        actor=actor[:100],
        event=event[:60],
        payload=clean,
        prev_hash=prev or GENESIS,
        hash=chain_hash(prev or GENESIS, canonical(ts, run_id, actor[:100], event[:60], clean)),
    )
    session.add(entry)
    await session.flush()
    return entry


@dataclass
class ChainReport:
    entries: int
    valid: bool
    first_broken_id: int | None = None
    reason: str | None = None


async def verify_chain(session: AsyncSession, batch: int = 1000) -> ChainReport:
    prev = GENESIS
    count = 0
    last_id = 0
    while True:
        rows = (
            await session.scalars(select(AuditLog).where(AuditLog.id > last_id).order_by(AuditLog.id).limit(batch))
        ).all()
        if not rows:
            return ChainReport(entries=count, valid=True)
        for row in rows:
            if row.prev_hash != prev:
                return ChainReport(entries=count, valid=False, first_broken_id=row.id, reason="prev_hash mismatch")
            expected = chain_hash(prev, canonical(row.ts, row.run_id, row.actor, row.event, row.payload))
            if expected != row.hash:
                return ChainReport(entries=count, valid=False, first_broken_id=row.id, reason="hash mismatch")
            prev = row.hash
            count += 1
            last_id = row.id
