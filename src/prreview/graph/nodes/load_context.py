"""load_context: deterministic preparation, access control and limits (no LLM)."""

from __future__ import annotations

from typing import Any

from langgraph.runtime import Runtime

from prreview.diff.parser import build_changed_file
from prreview.domain.models import ChangedFile, PullRequestRef
from prreview.graph.context import ReviewContext
from prreview.graph.nodes._common import gather_limited
from prreview.graph.state import ReviewState
from prreview.logging import get_logger
from prreview.repo_config import CONFIG_PATH, RepoConfig, RepoConfigError, parse_repo_config
from prreview.tools.osv import is_dependency_file

log = get_logger(__name__)

MAX_FILE_CHARS = 200_000
MANIFESTS = ("package.json", "pyproject.toml", "requirements.txt", "requirements-dev.txt", "setup.cfg", "tsconfig.json")


def pr_ref_from_api(installation_id: int, data: dict[str, Any]) -> PullRequestRef:
    base_repo = data["base"]["repo"]
    return PullRequestRef(
        installation_id=installation_id,
        repo_id=int(base_repo["id"]),
        owner=base_repo["owner"]["login"],
        repo=base_repo["name"],
        number=int(data["number"]),
        head_sha=data["head"]["sha"],
        base_sha=data["base"]["sha"],
        base_ref=data["base"].get("ref", ""),
        head_ref=data["head"].get("ref", ""),
        title=data.get("title") or "",
        body=data.get("body") or "",
        author=(data.get("user") or {}).get("login", ""),
        draft=bool(data.get("draft", False)),
        private=bool(base_repo.get("private", True)),
        html_url=data.get("html_url", ""),
    )


def _skip(reason: str, *, notify: bool = False) -> dict[str, Any]:
    return {"status": "skipped", "skip_reason": reason, "scratchpad": {"notify_skip": notify}}


async def load_context(state: ReviewState, runtime: Runtime[ReviewContext]) -> dict[str, Any]:
    ctx = runtime.context
    settings = ctx.settings
    seed = state["pr"]
    run_id = state["run_id"]

    if settings.kill_switch:
        return _skip("global kill switch is active")
    if await ctx.recorder.is_paused(seed.repo_id):
        return _skip("reviews are paused for this repository")

    pr = pr_ref_from_api(seed.installation_id, await ctx.github.get_pull_request(seed.owner, seed.repo, seed.number))
    await ctx.recorder.run_started(run_id, pr, pr.thread_id)
    if pr.draft and not settings.review_drafts:
        return {"pr": pr, **_skip("draft pull request")}

    config_error: str | None = None
    try:
        config = parse_repo_config(await ctx.github.get_file_text(pr.owner, pr.repo, CONFIG_PATH, pr.base_sha))
    except RepoConfigError as exc:
        config, config_error = RepoConfig(), str(exc)[:500]
    if not config.enabled:
        return {"pr": pr, "config": config, **_skip(f"disabled by {CONFIG_PATH} on the base branch")}

    raw_files = await ctx.github.list_pull_request_files(pr.owner, pr.repo, pr.number)
    changed: list[ChangedFile] = [build_changed_file(raw, config)[0] for raw in raw_files]

    max_files = min(config.limits.max_changed_files or settings.max_changed_files, settings.max_changed_files * 2)
    max_lines = min(config.limits.max_changed_lines or settings.max_changed_lines, settings.max_changed_lines * 2)
    reviewable = [f for f in changed if f.reviewable]
    total_lines = sum(f.additions + f.deletions for f in reviewable)
    if len(reviewable) > max_files or total_lines > max_lines:
        return {
            "pr": pr,
            "config": config,
            "changed_files": changed,
            **_skip(
                f"pull request too large ({len(reviewable)} files, {total_lines} changed lines; "
                f"limits {max_files}/{max_lines})",
                notify=True,
            ),
        }

    too_large: set[str] = set()

    async def fetch(path: str, ref: str, key: str | None = None) -> tuple[str, str | None]:
        text = await ctx.github.get_file_text(pr.owner, pr.repo, path, ref)
        if text is not None and len(text) > MAX_FILE_CHARS:
            if ref == pr.head_sha:
                too_large.add(key or path)
            text = None
        return key or path, text

    head_pairs = await gather_limited([lambda p=f.path: fetch(p, pr.head_sha) for f in reviewable])
    base_pairs = await gather_limited(
        [
            lambda p=(f.previous_path or f.path), k=f.path: fetch(p, pr.base_sha, k)
            for f in reviewable
            if f.status.value != "added"
        ]
    )
    head_contents = {p: t for p, t in head_pairs if t is not None}
    base_contents = {p: t for p, t in base_pairs if t is not None}
    errors = [f"config: {config_error}"] if config_error else []
    scratchpad: dict[str, Any] = {"config_error": config_error} if config_error else {}
    # Without the content only the sandbox's static analysis tools see these files: say so in the review.
    gaps = [
        f"{f.path}, whole file ({f'over {MAX_FILE_CHARS} characters' if f.path in too_large else 'content unavailable'})"
        for f in reviewable
        if f.added_lines and f.path not in head_contents
    ]
    if gaps:
        errors.append(f"load_context: not analysed beyond the static analysis tools: {'; '.join(gaps)}")
        scratchpad["coverage_gaps"] = gaps

    async def fetch_dependency(path: str, ref: str) -> tuple[str, str | None]:
        # Lockfiles are routinely larger than the prompt limit; they are only parsed, never sent to an LLM,
        # so only the gateway's own size cap applies.
        return path, await ctx.github.get_file_text(pr.owner, pr.repo, path, ref)

    dependency_files: dict[str, dict[str, str | None]] = {}
    unparsed: list[str] = []
    for f in changed:
        if is_dependency_file(f.path) and f.status.value != "removed":
            (_, head), (_, base) = await gather_limited(
                [lambda p=f.path: fetch_dependency(p, pr.head_sha), lambda p=f.path: fetch_dependency(p, pr.base_sha)]
            )
            dependency_files[f.path] = {"head": head, "base": base}
            if head is None:
                unparsed.append(f.path)
    if unparsed:
        errors.append(
            "load_context: dependency analysis (OSV) incomplete, content unavailable or too large: "
            + ", ".join(unparsed)
        )

    repo_paths = await ctx.github.get_tree_paths(pr.owner, pr.repo, pr.head_sha)
    manifest_pairs = await gather_limited(
        [lambda p=m: fetch_dependency(p, pr.head_sha) for m in MANIFESTS if m in repo_paths]
    )
    manifests = {p: t for p, t in manifest_pairs if t is not None}

    check_run_id = await ctx.github.create_check_run(
        pr.owner,
        pr.repo,
        {
            "name": settings.check_run_name,
            "head_sha": pr.head_sha,
            "status": "in_progress",
            "external_id": run_id,
            "details_url": f"{settings.public_base_url.rstrip('/')}/runs/{run_id}",
            "output": {
                "title": "Multi-agent review in progress",
                "summary": "Diff analysis, static analysis, security review and sandboxed test generation are running.",
            },
        },
    )
    mode = "sast_only" if ctx.monthly_budget_exceeded or settings.llm_provider == "none" else "full"
    await ctx.recorder.run_updated(run_id, check_run_id=check_run_id, mode=mode, status="running")
    await ctx.recorder.audit(
        "review_started",
        {"repo": pr.full_name, "pr": pr.number, "head_sha": pr.head_sha, "files": len(reviewable), "mode": mode},
        run_id=run_id,
    )
    log.info("review_context_loaded", run_id=run_id, repo=pr.full_name, pr=pr.number, files=len(reviewable), mode=mode)
    return {
        "pr": pr,
        "config": config,
        "config_error": config_error,
        "mode": mode,
        "status": "running",
        "check_run_id": check_run_id,
        "changed_files": changed,
        "head_contents": head_contents,
        "base_contents": base_contents,
        "repo_paths": repo_paths,
        "manifests": manifests,
        "dependency_files": dependency_files,
        "test_iteration": 0,
        "scratchpad": scratchpad,
        "errors": errors,
    }
