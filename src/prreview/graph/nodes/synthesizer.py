"""Synthesizer agent: deterministic rendering + sanitised LLM summary, then publishing."""

from __future__ import annotations

import asyncio
from typing import Any

from langgraph.runtime import Runtime

from prreview import __version__
from prreview.config import Settings
from prreview.diff.parser import parse_patch
from prreview.domain.models import CheckConclusion, Finding, PullRequestRef, ReviewEvent, Severity
from prreview.github.render import (
    AI_DISCLOSURE,
    annotation,
    inline_comment,
    render_template,
    review_body,
    skipped_files,
)
from prreview.graph.context import ReviewContext
from prreview.graph.nodes._common import kill_switch_active, usage_entry
from prreview.graph.state import PublishResult, ReviewDecision, ReviewState
from prreview.guardrails.injection import redact_reflections, secret_literals
from prreview.guardrails.spotlight import new_nonce, preamble
from prreview.llm.prompts import PROMPT_VERSIONS, render
from prreview.llm.schemas import ReviewSummary
from prreview.logging import get_logger
from prreview.repo_config import RepoConfig

log = get_logger(__name__)
ANNOTATION_BATCH = 50
MAX_GAPS_LISTED = 5
# The state GitHub gives a REQUEST_CHANGES review: it blocks merging until it is dismissed.
BLOCKING_REVIEW_STATE = "CHANGES_REQUESTED"
# Verdicts of a generated test that say something about the code; the others only say the test could not tell.
CONCLUSIVE_VERDICTS = frozenset({"passed", "product_bug"})
# Withdrawing earlier reviews is optional: its GitHub calls must leave the node the time it needs to publish the
# review and close the Check Run. One limit for the listing, one for all the dismissals together.
WITHDRAWAL_LISTING_TIMEOUT_S = 20.0
WITHDRAWAL_BUDGET_S = 30.0


# API fields that must reach GitHub verbatim: values chosen by the PR author must not be able to turn
# them into "[REDACTED:secret]" (a 422 that drops the review, or comments detached from their file).
STRUCTURAL_FIELDS = frozenset(
    {
        "event",
        "commit_id",
        "path",
        "line",
        "side",
        "start_line",
        "start_side",
        "end_line",
        "start_column",
        "end_column",
        "annotation_level",
        "conclusion",
        "status",
        "head_sha",
        "external_id",
        "details_url",
    }
)


def guard_payload(value: Any, secrets: set[str]) -> Any:
    """Last line of defence: never echo secret-looking values from the PR back to GitHub."""
    if isinstance(value, str):
        return redact_reflections(value, secrets)
    if isinstance(value, dict):
        return {k: v if k in STRUCTURAL_FIELDS else guard_payload(v, secrets) for k, v in value.items()}
    if isinstance(value, list):
        return [guard_payload(v, secrets) for v in value]
    return value


def _deterministic_summary(findings: list[Finding], intent: str) -> str:
    if not findings:
        return f"No security issues were found on the changed lines. Change intent: {intent}"
    worst = findings[0]
    return (
        f"{len(findings)} finding(s); the most severe is **{worst.severity.value}**: {worst.title} "
        f"(`{worst.location.path}:{worst.location.start_line}`)."
    )


def _http_status(exc: BaseException) -> int | None:
    """HTTP status of a failed GitHub call: githubkit's ``RequestFailed`` or an error raised from one."""
    for error in (exc, exc.__cause__):
        for candidate in (error, getattr(error, "response", None)):
            status = getattr(candidate, "status_code", None)
            if isinstance(status, int):
                return status
    return None


def _apply_approval(state: ReviewState, findings: list[Finding]) -> tuple[list[Finding], ReviewEvent, list[str]]:
    decision = state.get("decision") or ReviewDecision()
    approval = state.get("approval")
    notes: list[str] = []
    event = decision.event
    if approval and approval.decision:
        action, actor = approval.decision.action, approval.decision.actor
        if action == "publish_comment":
            event = ReviewEvent.COMMENT
            notes.append(f"Published as a comment-only review by decision of {actor}.")
        elif action == "downgrade":
            event = ReviewEvent.COMMENT
            findings = [
                f.model_copy(update={"severity": Severity.HIGH, "needs_verification": True})
                if f.severity is Severity.CRITICAL
                else f
                for f in findings
            ]
            notes.append(f"Critical findings downgraded to high by {actor}.")
        else:
            notes.append(f"Publication approved by {actor}.")
    return findings, event, notes


def results_may_be_partial(state: ReviewState, settings: Settings) -> bool:
    """Whether this review may have missed something: it ran with errors or gaps, or its own tests told it nothing."""
    scratch = state.get("scratchpad", {})
    verdicts = state.get("test_verdicts", {})
    # A failed installation or a timeout is not an error of the run: it only shows in the verdict of each test.
    unverified = any(
        (verdict := verdicts.get(test.id)) is None or verdict.verdict not in CONCLUSIVE_VERDICTS
        for test in state.get("generated_tests", [])
    )
    return bool(
        state.get("errors")
        or unverified
        or scratch.get("coverage_gaps")
        or scratch.get("injection_suspected")
        or scratch.get("prompt_injection_detected")
        # The budget ran out. With the LLM disabled by configuration, static analysis is the whole review.
        or (state.get("mode") == "sast_only" and settings.llm_provider != "none")
    )


def withdrawal_obstacle(state: ReviewState, settings: Settings, findings: list[Finding]) -> str | None:
    """Why this review cannot stand in for an earlier one that requests changes; None when it can.

    Any finding counts, whatever its severity: what backed the earlier review may still be there in a weaker form,
    because a finding that lost its evidence is published with a lower severity instead of being dropped.
    """
    if findings:
        return "this review still reports findings"
    if results_may_be_partial(state, settings):
        return "the results of this run may be partial"
    return None


async def _blocking_reviews_by_this_app(ctx: ReviewContext, pr: PullRequestRef) -> list[int]:
    """This app's earlier reviews that still request changes. An unknown answer withdraws nothing."""
    bot = f"{ctx.settings.github_app_slug}[bot]".lower()
    try:
        reviews = await asyncio.wait_for(
            ctx.github.list_reviews(pr.owner, pr.repo, pr.number), WITHDRAWAL_LISTING_TIMEOUT_S
        )
    except Exception as exc:  # optional step: the review itself must still be published
        log.warning("reviews_not_listed", error=exc.__class__.__name__, detail=str(exc)[:300])
        return []
    return [
        int(review["id"])
        for review in reviews
        if review.get("state") == BLOCKING_REVIEW_STATE
        and str((review.get("user") or {}).get("login", "")).lower() == bot
    ]


async def _withdraw(ctx: ReviewContext, pr: PullRequestRef, obsolete: list[int], *, by: int, run_id: str) -> list[int]:
    """Dismiss this app's obsolete blocking reviews; the ones that are still blocking are returned."""
    dismissed: list[int] = []
    message = f"Superseded by the review of {pr.head_sha[:7]}, which no longer requests changes."
    try:
        # One budget for the whole loop: per-call limits would add up with every review that hangs.
        async with asyncio.timeout(WITHDRAWAL_BUDGET_S):
            for review_id in obsolete:
                try:
                    await ctx.github.dismiss_review(pr.owner, pr.repo, pr.number, review_id, message)
                except Exception as exc:  # the new review is already published: a refusal must not fail the run
                    log.warning(
                        "review_not_dismissed", review_id=review_id, error=exc.__class__.__name__, detail=str(exc)[:300]
                    )
                else:
                    dismissed.append(review_id)
    except TimeoutError:
        log.warning("review_withdrawal_timed_out", pending=len(obsolete) - len(dismissed))
    refused = [review_id for review_id in obsolete if review_id not in dismissed]
    if dismissed:
        await ctx.recorder.audit("review_dismissed", {"review_ids": dismissed, "superseded_by": by}, run_id=run_id)
    if refused:
        await ctx.recorder.audit("review_dismissal_failed", {"review_ids": refused}, run_id=run_id)
    return refused


async def synthesizer(state: ReviewState, runtime: Runtime[ReviewContext]) -> dict[str, Any]:
    ctx = runtime.context
    settings = ctx.settings
    pr = state["pr"]
    run_id = state["run_id"]
    check_run_id = state.get("check_run_id")

    current = await ctx.github.get_pull_request(pr.owner, pr.repo, pr.number)
    if current["head"]["sha"] != pr.head_sha:
        if check_run_id:
            await ctx.github.update_check_run(
                pr.owner,
                pr.repo,
                check_run_id,
                {
                    "status": "completed",
                    "conclusion": "neutral",
                    "output": {
                        "title": "Superseded by a newer commit",
                        "summary": "A newer commit was pushed; it is reviewed separately.",
                    },
                },
            )
        await ctx.recorder.run_updated(run_id, status="superseded")
        return {"status": "superseded"}
    stopped = state.get("scratchpad", {}).get("kill_switch") or await kill_switch_active(ctx)
    if stopped or await ctx.recorder.is_paused(pr.repo_id):
        if check_run_id:
            await ctx.github.update_check_run(
                pr.owner,
                pr.repo,
                check_run_id,
                {
                    "status": "completed",
                    "conclusion": "cancelled",
                    "output": {
                        "title": "Review stopped by kill switch",
                        "summary": "Publishing was stopped by an operator or maintainer.",
                    },
                },
            )
        await ctx.recorder.run_updated(run_id, status="skipped")
        return {"status": "skipped", "skip_reason": "kill switch"}

    config = state.get("config") or RepoConfig()
    findings, event, notes = _apply_approval(state, list(state.get("final_findings", [])))
    intent = str(state.get("scratchpad", {}).get("intent", pr.title))

    tests = state.get("generated_tests", [])
    verdicts = state.get("test_verdicts", {})
    base_results = state.get("scratchpad", {}).get("base_results", {})
    test_status = {}
    for t in tests:
        v = verdicts.get(t.id)
        label = {
            "passed": "✅ passes on head",
            "product_bug": "❌ fails on head (issue reproduced)",
            "test_bug": "⚠️ invalid test",
            "environment": "⚠️ environment error",
            "inconclusive": "❔ inconclusive",
        }.get(v.verdict if v else "", "not run")
        if base_results.get(t.id) == "passed":
            label += " · passes on base"
        test_status[t.id] = label
    shown_tests = [t for t in tests if verdicts.get(t.id) and verdicts[t.id].verdict in CONCLUSIVE_VERDICTS][:3]

    summary, highlights, usage = _deterministic_summary(findings, intent), [], []
    if state.get("mode") == "full" and findings:
        nonce = new_nonce()
        try:
            result = await ctx.llm.structured(
                task="summary",
                tier="fast",
                system=render("summary", "system", preamble=preamble(nonce)),
                user=render(
                    "summary",
                    "user",
                    nonce=nonce,
                    intent=intent[:600],
                    findings=findings[:30],
                    tests_total=len(tests),
                    tests_passed=sum(1 for v in verdicts.values() if v.verdict == "passed"),
                    pocs_reproduced=sum(1 for f in findings for e in f.evidence if e.kind.value == "poc_reproduced"),
                ),
                schema=ReviewSummary,
                metadata={"run_id": run_id, "agent": "synthesizer"},
            )
            summary, highlights = result.value.summary, result.value.highlights
            usage.append(usage_entry("summary", result))
        except Exception as exc:  # optional step: never fail the run, or lose a maintainer's approval, over it
            log.warning("summary_failed", error=exc.__class__.__name__, detail=str(exc)[:300])
            notes.append("The AI-written summary is unavailable for this run; a deterministic summary is shown.")

    changed = {f.path: set(f.added_lines) for f in state.get("changed_files", [])}
    patches = {f.path: parse_patch(f.patch) for f in state.get("changed_files", [])}
    eligible = [
        f
        for f in findings
        if f.severity.at_least(config.review.min_severity_to_comment)
        and f.location.start_line in changed.get(f.location.path, set())
    ]
    inline = eligible[: config.review.max_inline_comments]
    skipped = skipped_files(state.get("changed_files", []), state.get("head_contents", {}))
    errors = state.get("errors", [])
    if errors:
        notes.append(f"{len(errors)} non-fatal issue(s) during the run (see run details); results may be partial.")
    if state.get("mode") == "sast_only":
        notes.append(
            "LLM disabled by configuration: static analysis only (no AI security review or generated tests)."
            if settings.llm_provider == "none"
            else "Monthly LLM budget reached: static analysis only."
        )
    if state.get("config_error"):
        notes.append("The repository configuration file is invalid; defaults were used.")
    scratch = state.get("scratchpad", {})
    if scratch.get("injection_suspected") or scratch.get("prompt_injection_detected"):
        where = ", ".join(scratch.get("injection_locations", [])) or "the changed code"
        notes.append(
            f"Text addressed to AI reviewers was found in {where}. It was treated as data, and the agents' "
            "judgements that would lower risk were disregarded for this review."
        )
    if not config.agents.security:
        notes.append(
            "The AI security agent is disabled by the repository configuration (agents.security: false); "
            "security findings come from the static analysis tools only."
        )
    gaps = [str(g) for g in scratch.get("coverage_gaps", [])]
    if gaps:
        listed = "; ".join(gaps[:MAX_GAPS_LISTED])
        more = f"; and {len(gaps) - MAX_GAPS_LISTED} more" if len(gaps) > MAX_GAPS_LISTED else ""
        notes.append(f"Partial coverage, not shown to the AI security agent: {listed}{more}.")
    # GitHub keeps a "changes requested" review blocking until it is dismissed, whatever is reviewed later. A review
    # that no longer requests changes withdraws this app's earlier ones, unless their findings may still be there.
    obsolete = [] if event is ReviewEvent.REQUEST_CHANGES else await _blocking_reviews_by_this_app(ctx, pr)
    obstacle = withdrawal_obstacle(state, settings, findings)
    if obsolete and obstacle:
        notes.append(
            f"An earlier review by this app still requests changes. It was left in place because {obstacle}; "
            "a maintainer can dismiss it once its findings are resolved."
        )
    trace_url = ctx.langfuse_trace_url if (not pr.private and settings.langfuse_public_traces) else None
    run_url = f"{settings.public_base_url.rstrip('/')}/runs/{run_id}"
    models = sorted({u["model"] for u in [*state.get("llm_usage", []), *usage]})
    meta = {
        "generator": "devsecops-pr-review-agents",
        "version": __version__,
        "ai_generated": True,
        "run_id": run_id,
        "head_sha": pr.head_sha,
        "models": models,
        "prompt_versions": PROMPT_VERSIONS,
    }

    def render_body(inline_findings: list[Finding]) -> str:
        return review_body(
            findings=findings,
            inline=inline_findings,
            summary=summary,
            highlights=highlights,
            tests=shown_tests,
            test_status=test_status,
            decision_reasons=(state.get("decision") or ReviewDecision()).reasons,
            notes=notes,
            trace_url=trace_url,
            run_url=run_url,
            meta=meta,
            skipped=skipped,
        )

    secrets = secret_literals(state.get("head_contents", {}))
    payload = guard_payload(
        {
            "commit_id": pr.head_sha,
            "event": event.value,
            "body": render_body(inline),
            "comments": [
                inline_comment(
                    f, multi_line=patches[f.location.path].same_hunk(f.location.start_line, f.location.last_line)
                )
                for f in inline
            ],
        },
        secrets,
    )
    try:
        review_id = await ctx.github.create_review(pr.owner, pr.repo, pr.number, payload)
    except Exception as exc:
        # Only a 422 (an inline position GitHub rejects) guarantees nothing was created; after a timeout
        # or a 5xx the review may exist already and posting it again would duplicate it.
        if _http_status(exc) != 422 or not inline:
            raise
        log.warning("review_inline_rejected", error=str(exc)[:300])
        inline = []
        notes.append("GitHub rejected the inline comment positions, so the findings are only listed in this review.")
        payload["comments"] = []
        payload["body"] = guard_payload(render_body(inline), secrets)
        review_id = await ctx.github.create_review(pr.owner, pr.repo, pr.number, payload)

    # Close the race between the pre-publication SHA check and create_review(): if a commit landed
    # meanwhile, a blocking review would apply to stale code, so it is dismissed.
    latest = await ctx.github.get_pull_request(pr.owner, pr.repo, pr.number)
    if latest["head"]["sha"] != pr.head_sha:
        if event is ReviewEvent.REQUEST_CHANGES:
            await ctx.github.dismiss_review(
                pr.owner, pr.repo, pr.number, review_id, "Superseded by a newer commit; it will be reviewed separately."
            )
        if check_run_id:
            await ctx.github.update_check_run(
                pr.owner,
                pr.repo,
                check_run_id,
                {
                    "status": "completed",
                    "conclusion": "neutral",
                    "output": {
                        "title": "Superseded by a newer commit",
                        "summary": "A newer commit was pushed while publishing.",
                    },
                },
            )
        await ctx.recorder.run_updated(run_id, status="superseded", review_id=review_id)
        await ctx.recorder.audit("review_superseded_after_publish", {"review_id": review_id}, run_id=run_id)
        return {"status": "superseded", "llm_usage": usage}
    if obsolete and not obstacle and await _withdraw(ctx, pr, obsolete, by=review_id, run_id=run_id):
        notes.append(
            "An earlier review by this app still requests changes and could not be dismissed automatically; "
            "a maintainer can dismiss it."
        )

    decision = state.get("decision") or ReviewDecision()
    conclusion = decision.conclusion
    approval = state.get("approval")
    action = approval.decision.action if approval and approval.decision else None
    # Only a maintainer's "comment only" or "downgrade" choice softens the check; "publish" keeps it as proposed.
    if conclusion is CheckConclusion.FAILURE and action in ("publish_comment", "downgrade"):
        conclusion = CheckConclusion.NEUTRAL
    counts = {s.value: sum(1 for f in findings if f.severity is s) for s in Severity}
    headline = (
        "No security findings on the changed lines"
        if not findings
        else f"{len(findings)} finding(s) on the changed lines"
    )
    lines = [
        *decision.reasons,
        *notes,
        f"LLM cost for this run: ${sum(u['cost_usd'] for u in [*state.get('llm_usage', []), *usage]):.4f}",
    ]
    if check_run_id:
        annotations = guard_payload([annotation(f) for f in findings if f.location.path in changed], secrets)
        summary_md = guard_payload(
            render_template(
                "check_summary.md.j2",
                headline=headline,
                counts=counts,
                lines=lines,
                trace_url=trace_url,
                disclosure=AI_DISCLOSURE,
                skipped=skipped,
            ),
            secrets,
        )
        await ctx.github.update_check_run(
            pr.owner,
            pr.repo,
            check_run_id,
            {
                "status": "completed",
                "conclusion": conclusion.value,
                "output": {"title": headline, "summary": summary_md, "annotations": annotations[:ANNOTATION_BATCH]},
            },
        )
        for start in range(ANNOTATION_BATCH, len(annotations), ANNOTATION_BATCH):
            await ctx.github.update_check_run(
                pr.owner,
                pr.repo,
                check_run_id,
                {
                    "output": {
                        "title": headline,
                        "summary": summary_md,
                        "annotations": annotations[start : start + ANNOTATION_BATCH],
                    }
                },
            )
    published = PublishResult(
        review_id=review_id, check_run_id=check_run_id, inline_comments=len(inline), event=event, trace_url=trace_url
    )
    await ctx.recorder.run_updated(
        run_id, status="completed", review_id=review_id, conclusion=conclusion.value, event=event.value
    )
    await ctx.recorder.audit(
        "review_published",
        {"review_id": review_id, "event": event.value, "inline": len(inline), "counts": counts},
        run_id=run_id,
    )
    return {"published": published, "status": "completed", "llm_usage": usage}


async def report_skip(state: ReviewState, runtime: Runtime[ReviewContext]) -> dict[str, Any]:
    ctx = runtime.context
    pr = state.get("pr")
    reason = state.get("skip_reason") or "skipped"
    if pr is not None:
        await ctx.recorder.run_updated(state["run_id"], status="skipped", skip_reason=reason)
        await ctx.recorder.audit("review_skipped", {"reason": reason}, run_id=state["run_id"])
    if pr is not None and state.get("scratchpad", {}).get("notify_skip"):
        await ctx.github.create_check_run(
            pr.owner,
            pr.repo,
            {
                "name": ctx.settings.check_run_name,
                "head_sha": pr.head_sha,
                "status": "completed",
                "conclusion": "neutral",
                "output": {"title": "Review skipped", "summary": f"The automated review was skipped: {reason}."},
            },
        )
    return {"status": "skipped"}
