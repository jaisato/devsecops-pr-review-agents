"""Helpers shared by graph nodes."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Iterable
from typing import Any

from langgraph.runtime import Runtime

from prreview.graph.context import ReviewContext
from prreview.llm.client import LLMResult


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
