# ADR-0006: PostgreSQL for everything (data, queue, checkpoints, memory, audit)

- Status: accepted

## Decision
One PostgreSQL 16 instance holds: application tables (SQLAlchemy 2 + Alembic), the job queue (Procrastinate, with
per-PR `lock` and `queueing_lock` to serialise and coalesce reviews), LangGraph checkpoints (`AsyncPostgresSaver`
with a strict msgpack allow-list) and long-term memory (`AsyncPostgresStore`, used for maintainer suppressions), plus the
hash-chained audit log.

## Consequences
- One stateful service to back up (dumps to S3-compatible object storage, 35-day retention) and to secure.
- Throughput is bounded by worker concurrency, not by the queue; adequate for a free public app.
