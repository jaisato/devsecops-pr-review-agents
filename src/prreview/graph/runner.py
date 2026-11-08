"""Entry points to run and resume a review graph with tracing and failure handling."""

from __future__ import annotations

import asyncio
from typing import Any

from langgraph.types import Command

from prreview.domain.models import PullRequestRef
from prreview.graph.context import ReviewContext
from prreview.graph.state import ApprovalDecision
from prreview.logging import get_logger
from prreview.observability.langfuse import Tracing

log = get_logger(__name__)
RECURSION_LIMIT = 80
FAILED_SUMMARY = "The automated review failed internally; no results were published. The operators have been notified."
INTERRUPTED_SUMMARY = (
    "The automated review was interrupted before it finished (for example by a worker restart); no results were "
    "published. Re-run this check or comment `/ai-review rerun` to review the pull request again."
)


class StaleApprovalError(RuntimeError):
    """The approval targets an interrupt that is no longer pending (already answered or superseded)."""


async def pending_interrupts(graph: Any, run_id: str) -> list[str]:
    snapshot = await graph.aget_state({"configurable": {"thread_id": run_id}})
    return [i.id for i in getattr(snapshot, "interrupts", ()) or ()]


def _config(run_id: str, callbacks: list[Any]) -> dict[str, Any]:
    return {
        "configurable": {"thread_id": run_id},
        "callbacks": callbacks,
        "recursion_limit": RECURSION_LIMIT,
        "run_name": "devsecops-pr-review",
    }


def interrupt_id(result: dict[str, Any]) -> str | None:
    interrupts = result.get("__interrupt__") or ()
    return interrupts[0].id if interrupts else None


async def _fail(
    ctx: ReviewContext, run_id: str, pr: PullRequestRef, check_run_id: int | None, exc: BaseException
) -> None:
    interrupted = isinstance(exc, asyncio.CancelledError)
    if interrupted:
        log.warning("review_interrupted", run_id=run_id)
        error = "interrupted: the job was cancelled (worker shutdown or abort)"
    else:
        log.exception("review_failed", run_id=run_id, error=str(exc))
        error = f"{exc.__class__.__name__}: {str(exc)[:300]}"
    await ctx.recorder.run_updated(run_id, status="failed", error=error)
    await ctx.recorder.audit("review_failed", {"error": exc.__class__.__name__}, run_id=run_id)
    if check_run_id:
        try:
            await ctx.github.update_check_run(
                pr.owner,
                pr.repo,
                check_run_id,
                {
                    "status": "completed",
                    "conclusion": "neutral",
                    "output": {
                        "title": "Review interrupted" if interrupted else "Review failed",
                        "summary": INTERRUPTED_SUMMARY if interrupted else FAILED_SUMMARY,
                    },
                },
            )
        except Exception:
            log.warning("check_run_failure_update_failed", run_id=run_id)


async def run_review(
    graph: Any, ctx: ReviewContext, tracing: Tracing, *, run_id: str, pr: PullRequestRef
) -> dict[str, Any]:
    with tracing.review(run_id, pr) as trace:
        ctx.langfuse_trace_url = trace.url
        await ctx.recorder.run_updated(run_id, trace_id=trace.trace_id, trace_url=trace.url)
        try:
            result = await graph.ainvoke(
                {"run_id": run_id, "pr": pr}, config=_config(run_id, trace.callbacks), context=ctx
            )
        except (Exception, asyncio.CancelledError) as exc:
            snapshot = await graph.aget_state({"configurable": {"thread_id": run_id}})
            await _fail(ctx, run_id, pr, (snapshot.values or {}).get("check_run_id"), exc)
            raise
        trace.publish(result.get("pr") or pr.model_copy(update={"private": True}))
    pending = interrupt_id(result)
    if pending:
        await ctx.recorder.run_updated(run_id, status="awaiting_approval", interrupt_id=pending)
    return result


async def resume_review(
    graph: Any,
    ctx: ReviewContext,
    tracing: Tracing,
    *,
    run_id: str,
    pr: PullRequestRef,
    pending_interrupt_id: str,
    decision: ApprovalDecision,
) -> dict[str, Any]:
    """Resume a paused run. Keyed by interrupt id so a stale answer cannot be applied to a newer pause."""
    if pending_interrupt_id not in await pending_interrupts(graph, run_id):
        await ctx.recorder.audit(
            "approval_rejected_stale", {"interrupt_id": pending_interrupt_id}, run_id=run_id, actor=decision.actor
        )
        raise StaleApprovalError(f"interrupt {pending_interrupt_id} is not pending for run {run_id}")
    with tracing.review(run_id, pr, phase="resume") as trace:
        ctx.langfuse_trace_url = trace.url
        try:
            result = await graph.ainvoke(
                Command(resume={pending_interrupt_id: decision.model_dump()}),
                config=_config(run_id, trace.callbacks),
                context=ctx,
            )
        except (Exception, asyncio.CancelledError) as exc:
            snapshot = await graph.aget_state({"configurable": {"thread_id": run_id}})
            await _fail(ctx, run_id, pr, (snapshot.values or {}).get("check_run_id"), exc)
            raise
        # The checkpoint's visibility may predate a privatization: ask GitHub again before publishing the trace.
        trace.publish(await _current_visibility(ctx, result.get("pr") or pr))
    return result


async def _current_visibility(ctx: ReviewContext, pr: PullRequestRef) -> PullRequestRef:
    """The pull request with the repository visibility GitHub reports now; private when it cannot be confirmed."""
    try:
        data = await ctx.github.get_pull_request(pr.owner, pr.repo, pr.number)
        private = bool(data["base"]["repo"].get("private", True))
    except Exception:
        private = True
    return pr.model_copy(update={"private": private})
