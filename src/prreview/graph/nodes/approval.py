"""Human-in-the-loop checkpoint (EU AI Act Art. 14) before publishing critical verdicts."""

from __future__ import annotations

from typing import Any

from langgraph.runtime import Runtime
from langgraph.types import interrupt

from prreview.domain.models import Severity
from prreview.github.render import AI_DISCLOSURE, render_template
from prreview.graph.context import ReviewContext
from prreview.graph.state import ApprovalDecision, ApprovalState, ReviewDecision, ReviewState

ACTIONS = [
    {"label": "Publish review", "description": "Publish the review as proposed", "identifier": "publish"},
    {
        "label": "Publish as comment",
        "description": "Publish without requesting changes",
        "identifier": "publish_comment",
    },
    {"label": "Discard", "description": "Do not publish this review", "identifier": "discard"},
]


def route_after_gate(state: ReviewState) -> str:
    if state.get("scratchpad", {}).get("kill_switch"):
        return "synthesizer"  # stops there without publishing; no maintainer is asked to approve anything
    decision = state.get("decision")
    return "request_approval" if decision is not None and decision.needs_approval else "synthesizer"


async def request_approval(state: ReviewState, runtime: Runtime[ReviewContext]) -> dict[str, Any]:
    """Idempotent: re-running after a resume does not post a second request."""
    approval = state.get("approval") or ApprovalState()
    if approval.requested:
        return {}
    ctx = runtime.context
    pr = state["pr"]
    decision = state.get("decision") or ReviewDecision()
    critical = [f for f in state.get("final_findings", []) if f.severity is Severity.CRITICAL]
    lines = [
        f"{len(critical)} critical finding(s) backed by deterministic evidence are ready to publish.",
        f"Proposed review event: {decision.event.value}.",
        "A maintainer with write access must choose an action below, or comment `/ai-review approve`, "
        "`/ai-review comment-only` or `/ai-review discard` on the pull request.",
    ]
    summary = render_template(
        "check_summary.md.j2",
        headline="Human approval required before publishing (EU AI Act Art. 14)",
        counts=decision.counts,
        lines=lines,
        trace_url=None,
        disclosure=AI_DISCLOSURE,
    )
    check_run_id = state.get("check_run_id")
    if check_run_id:
        await ctx.github.update_check_run(
            pr.owner,
            pr.repo,
            check_run_id,
            {
                "status": "completed",
                "conclusion": "action_required",
                "output": {"title": "Awaiting maintainer approval", "summary": summary},
                "actions": ACTIONS,
            },
        )
    await ctx.recorder.run_updated(state["run_id"], status="awaiting_approval")
    await ctx.recorder.audit(
        "approval_requested",
        {"critical": len(critical), "event": decision.event.value},
        run_id=state["run_id"],
    )
    return {"approval": ApprovalState(requested=True), "status": "awaiting_approval"}


async def hitl_gate(state: ReviewState, runtime: Runtime[ReviewContext]) -> dict[str, Any]:
    pr = state["pr"]
    answer = interrupt(
        {
            "type": "approval",
            "run_id": state["run_id"],
            "repo": pr.full_name,
            "pr": pr.number,
            "head_sha": pr.head_sha,
            "counts": (state.get("decision") or ReviewDecision()).counts,
        },
        response_schema=ApprovalDecision,
    )
    decision = answer if isinstance(answer, ApprovalDecision) else ApprovalDecision.model_validate(answer)
    await runtime.context.recorder.audit(
        "approval_received",
        {"action": decision.action, "source": decision.source},
        run_id=state["run_id"],
        actor=decision.actor,
    )
    approval = (state.get("approval") or ApprovalState()).model_copy(update={"decision": decision})
    return {"approval": approval, "status": "running"}


def route_after_hitl(state: ReviewState) -> str:
    approval = state.get("approval")
    if approval and approval.decision and approval.decision.action == "discard":
        return "discard_review"
    return "synthesizer"


async def discard_review(state: ReviewState, runtime: Runtime[ReviewContext]) -> dict[str, Any]:
    ctx = runtime.context
    pr = state["pr"]
    approval = state.get("approval")
    actor = approval.decision.actor if approval and approval.decision else "maintainer"
    check_run_id = state.get("check_run_id")
    if check_run_id:
        await ctx.github.update_check_run(
            pr.owner,
            pr.repo,
            check_run_id,
            {
                "status": "completed",
                "conclusion": "neutral",
                "output": {
                    "title": "Review discarded by a maintainer",
                    "summary": render_template(
                        "check_summary.md.j2",
                        headline=f"The AI review was discarded by @{actor}.",
                        counts={},
                        lines=["No review was published."],
                        trace_url=None,
                        disclosure=AI_DISCLOSURE,
                    ),
                },
            },
        )
    await ctx.recorder.run_updated(state["run_id"], status="discarded")
    await ctx.recorder.audit("review_discarded", {}, run_id=state["run_id"], actor=actor)
    return {"status": "discarded"}
