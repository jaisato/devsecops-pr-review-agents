"""Procrastinate application (Postgres-backed job queue: no Redis to operate)."""

from __future__ import annotations

import procrastinate

from prreview.config import Settings, get_settings

REVIEW_QUEUE = "reviews"
CONTROL_QUEUE = "control"
MAINTENANCE_QUEUE = "maintenance"
WORKER_QUEUES = (REVIEW_QUEUE, CONTROL_QUEUE, MAINTENANCE_QUEUE)


def build_app(settings: Settings) -> procrastinate.App:
    return procrastinate.App(
        connector=procrastinate.PsycopgConnector(conninfo=settings.database_url, kwargs={"prepare_threshold": None}),
        import_paths=["prreview.queue.tasks"],
    )


app = build_app(get_settings())
