"""Long-lived worker resources, created once per worker process."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from prreview.config import Settings, get_settings
from prreview.github.gateway import GitHubGatewayFactory
from prreview.github.githubkit_gateway import GitHubAppClients
from prreview.graph.builder import checkpoint_serde, compile_graph
from prreview.graph.context import ReviewContext
from prreview.llm.client import CostMeter, LangChainLLM, LLMClient
from prreview.observability.langfuse import Tracing
from prreview.persistence import repository as repo
from prreview.persistence.db import make_engine, make_session_factory
from prreview.persistence.recorder import DbRecorder
from prreview.sandbox.client import HttpSandboxClient, SandboxClient
from prreview.tools.osv import OSVClient

MAX_COST_PER_REVIEW_USD = 1.5


@dataclass
class Resources:
    settings: Settings
    engine: AsyncEngine
    sessions: async_sessionmaker[AsyncSession]
    pool: AsyncConnectionPool[Any]
    graph: Any
    store: Any
    github: GitHubGatewayFactory
    tracing: Tracing
    llm_factory: Callable[[], LLMClient] | None = None
    sandbox_factory: Callable[[], SandboxClient | None] | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def llm(self) -> LLMClient:
        if self.llm_factory is not None:
            return self.llm_factory()
        return LangChainLLM(self.settings, CostMeter(max_cost_usd=MAX_COST_PER_REVIEW_USD))

    def sandbox(self) -> SandboxClient | None:
        if self.sandbox_factory is not None:
            return self.sandbox_factory()
        return HttpSandboxClient(
            self.settings.sandbox_url,
            self.settings.sandbox_shared_secret.get_secret_value(),
            timeout_s=self.settings.sandbox_timeout_s,
        )

    async def context(self, installation_id: int) -> ReviewContext:
        async with self.sessions() as session:
            spent = await repo.monthly_cost(session)
            kill = (await repo.get_setting(session, "kill_switch")).get("enabled", False)
        settings = self.settings.model_copy(update={"kill_switch": self.settings.kill_switch or kill})
        return ReviewContext(
            settings=settings,
            github=self.github.for_installation(installation_id),
            llm=self.llm(),
            recorder=DbRecorder(self.sessions),
            sandbox=self.sandbox(),
            osv=self.extra.get("osv", OSVClient()),
            monthly_budget_exceeded=spent >= settings.monthly_llm_budget_usd,
        )


_resources: Resources | None = None
_lock = asyncio.Lock()


async def get_resources() -> Resources:
    global _resources  # noqa: PLW0603 - one set of pooled resources per worker process
    async with _lock:
        if _resources is None:
            _resources = await create_resources(get_settings())
        return _resources


async def create_resources(
    settings: Settings,
    github: GitHubGatewayFactory | None = None,
    **overrides: Any,
) -> Resources:
    from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
    from langgraph.store.postgres.aio import AsyncPostgresStore

    engine = make_engine(settings)
    pool: AsyncConnectionPool[Any] = AsyncConnectionPool(
        settings.database_url,
        open=False,
        max_size=10,
        kwargs={"autocommit": True, "prepare_threshold": 0, "row_factory": dict_row},
    )
    await pool.open()
    saver = AsyncPostgresSaver(pool, serde=checkpoint_serde())  # type: ignore[arg-type]
    store = AsyncPostgresStore(pool)  # type: ignore[arg-type]
    return Resources(
        settings=settings,
        engine=engine,
        sessions=make_session_factory(engine),
        pool=pool,
        graph=compile_graph(checkpointer=saver, store=store),
        store=store,
        github=github or GitHubAppClients(settings),
        tracing=Tracing(settings),
        **overrides,
    )


async def close_resources(resources: Resources) -> None:
    await resources.pool.close()
    await resources.engine.dispose()
