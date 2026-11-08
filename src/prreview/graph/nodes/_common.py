"""Helpers shared by graph nodes."""

from __future__ import annotations

import asyncio
import dataclasses
import functools
from collections.abc import Awaitable, Callable, Iterable
from typing import Any, Protocol

from langgraph.runtime import Runtime
from pydantic import BaseModel

from prreview.graph.context import ReviewContext
from prreview.llm.client import LLMClient, LLMResult, LLMUnavailableError, Tier


def usage_entry(task: str, result: LLMResult[Any]) -> dict[str, Any]:
    u = result.usage
    return {
        "task": task,
        "model": u.model,
        "input_tokens": u.input_tokens,
        "output_tokens": u.output_tokens,
        "cost_usd": round(u.cost_usd, 6),
        "latency_s": round(u.latency_s, 3),
    }


async def gather_limited[T](factories: Iterable[Callable[[], Awaitable[T]]], limit: int = 8) -> list[T]:
    semaphore = asyncio.Semaphore(limit)

    async def run(factory: Callable[[], Awaitable[T]]) -> T:
        async with semaphore:
            return await factory()

    return await asyncio.gather(*(run(f) for f in factories))


def ctx_of(runtime: Runtime[ReviewContext]) -> ReviewContext:
    return runtime.context


async def kill_switch_active(ctx: ReviewContext) -> bool:
    """Environment switch, or the operator's database switch read now (not the copy taken at job start)."""
    return ctx.settings.kill_switch or await ctx.recorder.kill_switch_enabled()


class DeadlineLLM:
    """LLM client that gives up at ``deadline`` (event-loop time) with ``LLMUnavailableError``.

    LangGraph aborts the whole run when a node exceeds its ``timeout``; an LLM call that gives up
    first lets the node take its degradation branch instead.
    """

    def __init__(self, inner: LLMClient, deadline: float) -> None:
        self.inner = inner
        self.meter = inner.meter
        self.deadline = deadline

    async def structured[M: BaseModel](
        self,
        *,
        task: str,
        tier: Tier,
        system: str,
        user: str,
        schema: type[M],
        metadata: dict[str, Any] | None = None,
    ) -> LLMResult[M]:
        try:
            async with asyncio.timeout_at(self.deadline):
                return await self.inner.structured(
                    task=task, tier=tier, system=system, user=user, schema=schema, metadata=metadata
                )
        except TimeoutError as exc:
            raise LLMUnavailableError(f"{task}: no answer within the node's time budget") from exc


class GraphNode[S](Protocol):
    def __call__(self, state: S, runtime: Runtime[ReviewContext]) -> Awaitable[dict[str, Any]]: ...


def bounded_llm_time[S](node: GraphNode[S], seconds: float) -> GraphNode[S]:
    """Wrap a node so that its LLM calls end within ``seconds`` of the node's start."""

    @functools.wraps(node)
    async def run(state: S, runtime: Runtime[ReviewContext]) -> dict[str, Any]:
        ctx = runtime.context
        deadline = asyncio.get_running_loop().time() + seconds
        bounded = dataclasses.replace(ctx, llm=DeadlineLLM(ctx.llm, deadline))
        return await node(state, runtime.override(context=bounded))

    return run
