"""Schema management: Alembic (app tables), LangGraph checkpointer/store, Procrastinate."""

from __future__ import annotations

from alembic import command
from alembic.config import Config

from prreview.config import Settings


def alembic_config(settings: Settings) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", "prreview.persistence:migrations")
    cfg.set_main_option("sqlalchemy.url", settings.sqlalchemy_url.replace("%", "%%"))
    return cfg


def upgrade_app_schema(settings: Settings, revision: str = "head") -> None:
    command.upgrade(alembic_config(settings), revision)


async def setup_langgraph(settings: Settings) -> None:
    from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
    from langgraph.store.postgres.aio import AsyncPostgresStore

    async with AsyncPostgresSaver.from_conn_string(settings.database_url) as saver:
        await saver.setup()
    async with AsyncPostgresStore.from_conn_string(settings.database_url) as store:
        await store.setup()


async def setup_queue(settings: Settings) -> None:
    from prreview.queue.app import build_app

    app = build_app(settings)
    async with app.open_async():
        try:
            await app.schema_manager.apply_schema_async()
        except Exception as exc:  # already applied
            if "already exists" not in str(exc):
                raise


async def migrate_all(settings: Settings) -> None:
    upgrade_app_schema(settings)
    await setup_langgraph(settings)
    await setup_queue(settings)
