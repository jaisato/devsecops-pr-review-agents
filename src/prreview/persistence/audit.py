"""Hash-chained audit log: tamper-evident record of every decision (EU AI Act Art. 12)."""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from prreview.guardrails.redact import redact_text
from prreview.persistence.models import AuditLog, utcnow

GENESIS = "0" * 64
ANCHOR_VERSION = 1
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
    last_id: int | None = None
    last_hash: str | None = None
    last_ts: str | None = None


def _iso(ts: datetime) -> str:
    return ts.astimezone(UTC).isoformat(timespec="microseconds")


async def verify_chain(
    session: AsyncSession,
    batch: int = 1000,
    *,
    start: AuditAnchor | None = None,
    until_id: int | None = None,
) -> ChainReport:
    """Recompute the hash chain from genesis, or from ``start`` once older entries were archived."""
    prev = start.hash if start else GENESIS
    count = start.entries if start else 0
    last_id = start.id if start else 0
    report = ChainReport(
        entries=count, valid=True, last_id=start.id if start else None, last_hash=prev if start else None
    )
    while True:
        query = select(AuditLog).where(AuditLog.id > last_id)
        if until_id is not None:
            query = query.where(AuditLog.id <= until_id)
        rows = (await session.scalars(query.order_by(AuditLog.id).limit(batch))).all()
        if not rows:
            return report
        for row in rows:
            if row.prev_hash != prev:
                reason = "prev_hash mismatch"
                if start is None and count == 0:
                    reason = "chain does not start at genesis (entries archived or deleted; verify with --from-anchor)"
                return ChainReport(entries=count, valid=False, first_broken_id=row.id, reason=reason)
            expected = chain_hash(prev, canonical(row.ts, row.run_id, row.actor, row.event, row.payload))
            if expected != row.hash:
                return ChainReport(entries=count, valid=False, first_broken_id=row.id, reason="hash mismatch")
            prev = row.hash
            count += 1
            last_id = row.id
            report = ChainReport(entries=count, valid=True, last_id=row.id, last_hash=row.hash, last_ts=_iso(row.ts))


# ---------------------------------------------------------------- external anchors
# The chain only proves internal consistency: whoever can write the table (owner role, superuser) can delete the
# newest entries or recompute every hash. Anchors exported off the database server bind the chain to a point in
# time; ``verify_anchor`` detects truncation and rewrites up to the newest anchor.


@dataclass(frozen=True)
class AuditAnchor:
    id: int
    hash: str
    entries: int
    ts: str
    created_at: str
    signature: str | None = None

    def signed_payload(self) -> bytes:
        body = {
            "version": ANCHOR_VERSION,
            "id": self.id,
            "hash": self.hash,
            "entries": self.entries,
            "ts": self.ts,
            "created_at": self.created_at,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()

    def to_json(self) -> dict[str, Any]:
        data: dict[str, Any] = {"version": ANCHOR_VERSION, **asdict(self)}
        if self.signature is None:
            data.pop("signature")
        return data

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> AuditAnchor:
        try:
            return cls(
                id=int(data["id"]),
                hash=str(data["hash"]),
                entries=int(data["entries"]),
                ts=str(data.get("ts", "")),
                created_at=str(data.get("created_at", "")),
                signature=data.get("signature"),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"invalid audit anchor: {exc}") from exc


def _mac(key: str, anchor: AuditAnchor) -> str:
    return hmac.new(key.encode(), anchor.signed_payload(), hashlib.sha256).hexdigest()


def make_anchor(report: ChainReport, *, key: str | None = None) -> AuditAnchor:
    if not report.valid or report.last_id is None or report.last_hash is None:
        raise ValueError("cannot anchor an invalid or empty audit chain")
    anchor = AuditAnchor(
        id=report.last_id,
        hash=report.last_hash,
        entries=report.entries,
        ts=report.last_ts or "",
        created_at=_iso(utcnow()),
    )
    return replace(anchor, signature=_mac(key, anchor)) if key else anchor


def anchor_signature_problem(anchor: AuditAnchor, key: str | None) -> str | None:
    """With a key every anchor must carry a valid HMAC; without one, signed anchors cannot be trusted either."""
    if key is None:
        return "anchor is signed but PRREVIEW_AUDIT_ANCHOR_KEY is not set" if anchor.signature else None
    if not anchor.signature:
        return "anchor is not signed"
    if not hmac.compare_digest(_mac(key, anchor).encode(), str(anchor.signature).encode("utf-8", errors="replace")):
        return "anchor signature mismatch"
    return None


async def verify_anchor(
    session: AsyncSession,
    report: ChainReport,
    anchor: AuditAnchor,
    *,
    key: str | None,
    start: AuditAnchor | None = None,
) -> str:
    """``ok``, ``archived`` (before the verified range) or the reason the anchor contradicts the database."""
    problem = anchor_signature_problem(anchor, key)
    if problem:
        return problem
    if start is not None and anchor.id < start.id:
        return "archived"
    if start is not None and anchor.id == start.id:
        return "ok" if anchor.hash == start.hash else "anchor contradicts the --from-anchor boundary"
    row = await session.get(AuditLog, anchor.id)
    if row is None:
        return f"anchored entry {anchor.id} is missing"
    if row.hash != anchor.hash:
        return f"anchored entry {anchor.id} has a different hash"
    if report.valid and report.entries < anchor.entries:
        return f"chain has {report.entries} entries, fewer than the {anchor.entries} anchored"
    return "ok"
