"""Job handlers: plain async functions (testable without the queue) used by the tasks."""

from __future__ import annotations

import time
from typing import Any, Protocol

from prreview.domain.models import PullRequestRef
from prreview.github.commands import APPROVAL_ACTION, CHECK_ACTION, HELP, Command, parse_command
from prreview.github.gateway import WRITE_ROLES
from prreview.graph.context import ReviewContext
from prreview.graph.runner import StaleApprovalError, resume_review, run_review
from prreview.graph.state import ApprovalDecision
from prreview.guardrails.sanitize import sanitize_markdown
from prreview.llm.client import CostMeter
from prreview.logging import get_logger
from prreview.persistence import repository as repo
from prreview.persistence.audit import append_audit
from prreview.persistence.models import ReviewRun
from prreview.queue.admission import record_repository
from prreview.queue.resources import Resources

log = get_logger(__name__)
PURGE_STATUSES = {"completed", "skipped", "discarded", "superseded", "failed", "expired"}


async def delete_checkpoints(checkpointer: Any, run_id: str) -> None:
    try:
        await checkpointer.adelete_thread(run_id)
    except Exception as exc:
        log.warning("checkpoint_purge_failed", run_id=run_id, error=str(exc)[:200])


async def purge_checkpoints(res: Resources, run_id: str, state: dict[str, Any]) -> None:
    """Data minimisation: checkpoints hold file contents; drop them once a run is final.

    Findings, the run summary and the audit log are kept in their own tables.
    """
    if state.get("status") in PURGE_STATUSES and not state.get("__interrupt__"):
        await delete_checkpoints(res.graph.checkpointer, run_id)


class Enqueuer(Protocol):
    async def review(
        self,
        *,
        installation_id: int,
        repo_id: int,
        owner: str,
        repo_name: str,
        number: int,
        head_sha: str,
        trigger: str = "pull_request",
        private: bool = True,
        account_login: str = "",
    ) -> bool: ...

    async def resume(self, **kwargs: Any) -> None: ...


def meter_usage(meter: CostMeter) -> dict[str, Any]:
    """Every metered LLM call of this phase, including retried and failed attempts (the state only has winners)."""
    entries = [
        {
            "task": task,
            "model": usage.model,
            "input_tokens": usage.input_tokens,
            "output_tokens": usage.output_tokens,
            "cost_usd": round(usage.cost_usd, 6),
            "latency_s": round(usage.latency_s, 3),
        }
        for task, usage in meter.calls
    ]
    input_tokens, output_tokens = meter.total_tokens
    return {
        "cost_usd": meter.total_cost,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "usage": entries,
    }


async def _settle(
    res: Resources,
    ctx: ReviewContext,
    run_id: str,
    result: dict[str, Any] | None,
    *,
    latency_s: float | None = None,
) -> None:
    """Runs after success, failure and cancellation: bill the phase's LLM calls and drop dead checkpoints."""
    try:
        async with res.sessions.begin() as session:
            await repo.add_run_usage(session, run_id, latency_s=latency_s, **meter_usage(ctx.llm.meter))
    except Exception as exc:
        log.warning("run_usage_not_recorded", run_id=run_id, error=str(exc)[:200])
    if result is None:
        # The run failed or was cancelled: it can never be resumed, so its file contents have no purpose.
        await delete_checkpoints(res.graph.checkpointer, run_id)
    else:
        await purge_checkpoints(res, run_id, result)


def _pr_from_run(run: ReviewRun, installation_id: int) -> PullRequestRef:
    owner, _, name = run.repo_full_name.partition("/")
    return PullRequestRef(
        installation_id=installation_id,
        repo_id=run.repo_id,
        owner=owner,
        repo=name,
        number=run.pr_number,
        head_sha=run.head_sha,
        base_sha=run.base_sha,
        base_ref="",
        private=not run.public,
    )


async def handle_review(
    res: Resources,
    *,
    run_id: str,
    installation_id: int,
    repo_id: int,
    owner: str,
    repo_name: str,
    number: int,
    head_sha: str,
    private: bool = True,
) -> dict[str, Any]:
    ctx = await res.context(installation_id)
    # ``private`` comes from the signed webhook payload; unknown (older jobs) fails closed to a private trace.
    seed = PullRequestRef(
        installation_id=installation_id,
        repo_id=repo_id,
        owner=owner,
        repo=repo_name,
        number=number,
        head_sha=head_sha,
        base_sha="",
        base_ref="",
        private=private,
    )
    started = time.perf_counter()
    try:
        result = await run_review(res.graph, ctx, res.tracing, run_id=run_id, pr=seed)
    except BaseException:
        await _settle(res, ctx, run_id, None, latency_s=round(time.perf_counter() - started, 3))
        raise
    await _settle(res, ctx, run_id, result, latency_s=round(time.perf_counter() - started, 3))
    return result


async def handle_resume(
    res: Resources, *, run_id: str, interrupt_id: str, action: str, actor: str, source: str
) -> dict[str, Any] | None:
    async with res.sessions() as session:
        run = await repo.get_run(session, run_id)
    if run is None:
        return None
    ctx = await res.context(run.installation_id)
    decision = ApprovalDecision(action=action, actor=actor, source=source)  # type: ignore[arg-type]
    try:
        result = await resume_review(
            res.graph,
            ctx,
            res.tracing,
            run_id=run_id,
            pr=_pr_from_run(run, run.installation_id),
            pending_interrupt_id=interrupt_id,
            decision=decision,
        )
    except StaleApprovalError:
        log.info("stale_approval_ignored", run_id=run_id)
        return None
    except BaseException:
        await _settle(res, ctx, run_id, None)
        raise
    await _settle(res, ctx, run_id, result)
    return result


async def _authorized(res: Resources, installation_id: int, owner: str, repo_name: str, actor: str) -> bool:
    if not actor or actor == "ghost" or actor.endswith("[bot]"):
        return False
    gh = res.github.for_installation(installation_id)
    return (await gh.get_permission(owner, repo_name, actor)) in WRITE_ROLES


async def handle_check_action(
    res: Resources,
    enqueuer: Enqueuer,
    *,
    installation_id: int,
    owner: str,
    repo_name: str,
    check_run_id: int,
    identifier: str,
    actor: str,
) -> str:
    action = CHECK_ACTION.get(identifier)
    if action is None:
        return "unknown action"
    if not await _authorized(res, installation_id, owner, repo_name, actor):
        async with res.sessions.begin() as session:
            await append_audit(
                session, "approval_denied", {"identifier": identifier, "reason": "insufficient permission"}, actor=actor
            )
        return "forbidden"
    async with res.sessions() as session:
        run = await repo.run_by_check_run(session, check_run_id)
    if run is None or run.status != "awaiting_approval" or not run.interrupt_id:
        return "no pending approval"
    await enqueuer.resume(run_id=run.id, interrupt_id=run.interrupt_id, action=action, actor=actor, source="check_run")
    return "resumed"


async def handle_command(
    res: Resources,
    enqueuer: Enqueuer,
    *,
    installation_id: int,
    repo_id: int,
    owner: str,
    repo_name: str,
    number: int,
    author: str,
    body: str,
    head_sha: str | None = None,
    private: bool = True,
) -> str:
    command: Command | None = parse_command(body)
    if command is None:
        return "ignored"
    gh = res.github.for_installation(installation_id)
    if command.name == "help":
        await gh.create_issue_comment(owner, repo_name, number, HELP)
        return "help"
    if not await _authorized(res, installation_id, owner, repo_name, author):
        async with res.sessions.begin() as session:
            await append_audit(
                session, "command_denied", {"command": command.name, "repo": f"{owner}/{repo_name}"}, actor=author
            )
        return "forbidden"

    reply: str
    outcome: str
    if command.name in APPROVAL_ACTION:
        async with res.sessions() as session:
            run = await repo.awaiting_run(session, repo_id, number)
        if run is None or not run.interrupt_id:
            reply, outcome = "There is no review awaiting approval on this pull request.", "no pending approval"
        else:
            await enqueuer.resume(
                run_id=run.id,
                interrupt_id=run.interrupt_id,
                action=APPROVAL_ACTION[command.name],
                actor=author,
                source="comment",
            )
            reply, outcome = (
                f"Approval recorded (`{APPROVAL_ACTION[command.name]}`); the review will be updated shortly.",
                "resumed",
            )
    elif command.name in ("stop", "start"):
        async with res.sessions.begin() as session:
            # Before the first review there is no row to update, and the pause would be lost.
            await record_repository(
                session,
                res.settings,
                installation_id=installation_id,
                account_login=owner,
                repo_id=repo_id,
                repo_full_name=f"{owner}/{repo_name}",
                private=private,
            )
            await repo.set_repo_paused(session, repo_id, command.name == "stop")
            await append_audit(
                session,
                f"repo_{'paused' if command.name == 'stop' else 'resumed'}",
                {"repo": f"{owner}/{repo_name}"},
                actor=author,
            )
        reply = (
            "Automated reviews are paused for this repository."
            if command.name == "stop"
            else "Automated reviews are enabled again for this repository."
        )
        outcome = command.name
    elif command.name == "dismiss":
        fingerprint = command.argument or ""
        async with res.sessions() as session:
            record = await repo.finding_by_fingerprint(session, repo_id, fingerprint)
        suppression: dict[str, Any] = {"fingerprint": fingerprint, "by": author, "pr": number}
        if record is not None:
            # Lets the security agent know what was dismissed, not just a fingerprint.
            suppression.update(title=record.title, path=record.path, cwe=list(record.cwe or []))
        await res.store.aput(("suppressions", str(repo_id)), fingerprint, suppression)
        async with res.sessions.begin() as session:
            await append_audit(
                session, "finding_dismissed", {"repo": f"{owner}/{repo_name}", "fingerprint": fingerprint}, actor=author
            )
        reply, outcome = (
            f"Finding `{fingerprint}` will be suppressed in future reviews of this repository.",
            "dismissed",
        )
    else:  # rerun
        queued = await enqueuer.review(
            installation_id=installation_id,
            repo_id=repo_id,
            owner=owner,
            repo_name=repo_name,
            number=number,
            head_sha=head_sha or "",
            trigger="rerun",
            private=private,
        )
        reply, outcome = (
            ("A new review was queued." if queued else "A review is already queued or the daily quota is exhausted."),
            "rerun",
        )
    await gh.create_issue_comment(owner, repo_name, number, sanitize_markdown(reply, max_len=500))
    return outcome
