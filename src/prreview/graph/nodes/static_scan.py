"""Static analysis: SAST + secrets in the sandbox, Trojan Source + SCA in the worker."""

from __future__ import annotations

import asyncio
import re
from collections.abc import Iterable, Mapping
from typing import Any

from langgraph.runtime import Runtime

from prreview.domain.fingerprint import compute_fingerprint, short_id
from prreview.domain.models import (
    ChangedFile,
    Evidence,
    EvidenceKind,
    FileStatus,
    Finding,
    FindingSource,
    Location,
    Severity,
)
from prreview.domain.owasp import owasp_for_cwes
from prreview.github.gateway import GitHubError
from prreview.graph.context import ReviewContext
from prreview.graph.state import ReviewState
from prreview.guardrails.injection import InjectionHit, detect_injection
from prreview.logging import get_logger
from prreview.sandbox.client import SandboxError
from prreview.sandbox.protocol import StaticScanSpec, line_ranges
from prreview.tools import parse_tool_outputs
from prreview.tools.osv import MAX_PACKAGES, dependency_changes, dependency_count
from prreview.tools.trojan_source import scan_trojan_source

log = get_logger(__name__)

# Tarball download, runner queueing and the scan itself, then the OSV.dev lookups. Together they end before
# this node's LangGraph timeout (graph/builder.py), so a slow, busy or unreachable runner or OSV.dev degrades
# the review (recorded as partial) instead of failing it.
SANDBOX_BUDGET_S = 720
OSV_BUDGET_S = 120
# GitHub lists at most 3000 files per pull request.
MAX_SECRET_SCAN_FILES = 3000
_SUBMODULE_PATCH = re.compile(r"(@@ [^\n]*@@\n?|[+-]Subproject commit [0-9a-f]{40,64}\n?)+")

# Added lines per changed file; None when the patch was too large for the API (the whole file counts).
AddedLines = Mapping[str, set[int] | None]


def injection_finding(hit: InjectionHit) -> Finding:
    finding = Finding(
        id=f"sast:injection:{short_id(hit.source, hit.line, hit.kind)}",
        source=FindingSource.SAST,
        tool="injection-detector",
        rule_id=f"prompt-injection.{hit.kind}",
        title="Text addressed to AI reviewers (possible prompt injection)",
        description=(
            "This added line contains instructions aimed at automated or AI reviewers. It was treated as data and, for "
            "this review, the AI agents' judgements that would lower risk were disregarded. If it is intentional "
            "(e.g. a prompt-injection test fixture) dismiss this finding."
        ),
        severity=Severity.MEDIUM,
        confidence=0.7,
        cwe=["CWE-1427"],
        owasp=owasp_for_cwes(["CWE-1427"]),
        location=Location(path=hit.source, start_line=hit.line),
        snippet=hit.excerpt,
        remediation="Remove reviewer-directed instructions from code, comments and strings.",
        evidence=[Evidence(kind=EvidenceKind.SAST, detail=f"deterministic prompt-injection heuristic ({hit.kind})")],
    )
    finding.fingerprint = compute_fingerprint(finding)
    return finding


def scan_injection(state: ReviewState) -> tuple[list[Finding], list[str]]:
    """Deterministic prompt-injection markers in added lines, file names and the PR text."""
    pr = state["pr"]
    findings: list[Finding] = []
    notes: list[str] = []
    for changed in state.get("changed_files", []):
        normalised_path = changed.path.replace("_", " ").replace("-", " ").replace("/", " ").replace(".", " ")
        if detect_injection(normalised_path, changed.path):
            notes.append(f"file name `{changed.path}`")
        content = state.get("head_contents", {}).get(changed.path)
        if content is not None and changed.reviewable:
            findings.extend(
                injection_finding(h) for h in detect_injection(content, changed.path, set(changed.added_lines))
            )
    if detect_injection(f"{pr.title}\n{pr.body}", "pull_request"):
        notes.append("pull request title/description")
    return findings, notes


def secret_scan_targets(changed_files: Iterable[ChangedFile]) -> dict[str, set[int] | None]:
    """Every added or modified text file, whatever its language, and its added lines.

    Secrets leak from ``.env``, ``.npmrc``, YAML, JSON, Dockerfiles and shell scripts as much as from source
    code, so unlike SAST this ignores the language, path and generated/minified filters. Removed files,
    binary files (no patch and no additions) and submodule pointer bumps are left out.
    """
    targets: dict[str, set[int] | None] = {}
    for changed in changed_files:
        if changed.status is FileStatus.REMOVED:
            continue
        if changed.patch is None:
            if changed.additions > 0:
                targets[changed.path] = None
            continue
        if changed.added_lines and not _SUBMODULE_PATCH.fullmatch(changed.patch.strip() + "\n"):
            targets[changed.path] = set(changed.added_lines)
    return targets


def on_changed_lines(finding: Finding, added: AddedLines) -> bool:
    if finding.source is FindingSource.SCA:
        return True
    if finding.location.path not in added:
        return False
    lines = added[finding.location.path]
    if lines is None:
        return True
    span = range(finding.location.start_line, finding.location.last_line + 1)
    return any(line in lines for line in span)


async def static_scan(state: ReviewState, runtime: Runtime[ReviewContext]) -> dict[str, Any]:
    ctx = runtime.context
    pr = state["pr"]
    changed_files = state.get("changed_files", [])
    files = [f for f in changed_files if f.reviewable]
    secret_targets = secret_scan_targets(changed_files)
    added: dict[str, set[int] | None] = {**secret_targets, **{f.path: set(f.added_lines) for f in files}}
    findings: list[Finding] = []
    errors: list[str] = []

    for changed in files:
        content = state.get("head_contents", {}).get(changed.path)
        if content is not None:
            findings.extend(scan_trojan_source(changed.path, content, set(changed.added_lines)))

    secret_paths = sorted(secret_targets)
    if len(secret_paths) > MAX_SECRET_SCAN_FILES:
        errors.append(f"static_scan: secret scanning limited to {MAX_SECRET_SCAN_FILES} of {len(secret_paths)} files")
        secret_paths = secret_paths[:MAX_SECRET_SCAN_FILES]
    if ctx.sandbox is not None and (files or secret_paths):
        scanned = {f.path for f in files} | set(secret_paths)
        spec = StaticScanSpec(
            paths=[f.path for f in files],
            secret_paths=secret_paths,
            added_lines={p: line_ranges(lines) for p, lines in added.items() if p in scanned and lines is not None},
            languages=sorted({f.language for f in files if f.language}),
        )
        try:
            async with asyncio.timeout(SANDBOX_BUDGET_S):
                archive = await ctx.github.download_tarball(pr.owner, pr.repo, pr.head_sha)
                outputs = await ctx.sandbox.static_scan(installation_id=pr.installation_id, archive=archive, spec=spec)
            parsed, tool_errors = parse_tool_outputs(outputs)
            findings.extend(parsed)
            errors.extend(f"static_scan: {e}" for e in tool_errors)
        except (SandboxError, GitHubError, OSError) as exc:  # OSError includes TimeoutError (SANDBOX_BUDGET_S)
            log.warning("static_scan_unavailable", error=str(exc))
            what = "repository archive" if isinstance(exc, GitHubError) else "sandbox"
            errors.append(
                f"static_scan: {what} unavailable ({exc.__class__.__name__}); SAST and secret scanning skipped"
            )
    elif ctx.sandbox is None:
        errors.append("static_scan: no sandbox configured; SAST and secret scanning skipped")

    dependency_files = state.get("dependency_files", {})
    if ctx.osv is not None and dependency_files:
        changes = {
            path: dependency_changes(path, pair.get("base"), pair.get("head"))
            for path, pair in dependency_files.items()
        }
        changes = {p: c for p, c in changes.items() if c}
        if dependency_count(changes) > MAX_PACKAGES:
            errors.append(
                f"static_scan: OSV.dev checked the first {MAX_PACKAGES} of {dependency_count(changes)} changed "
                "dependencies; dependency analysis is incomplete"
            )
        if changes:
            try:
                async with asyncio.timeout(OSV_BUDGET_S):
                    findings.extend(
                        await ctx.osv.scan(changes, {p: pair.get("head") or "" for p, pair in dependency_files.items()})
                    )
            except Exception as exc:
                log.warning("osv_unavailable", error=str(exc))
                errors.append(f"static_scan: OSV.dev unavailable ({exc.__class__.__name__})")

    injection_findings, injection_notes = scan_injection(state)
    findings.extend(injection_findings)
    kept = [f for f in findings if on_changed_lines(f, added)]
    scratch: dict[str, Any] = {"static_counts": {"total": len(findings), "on_changed_lines": len(kept)}}
    if injection_findings or injection_notes:
        scratch["injection_suspected"] = True
        scratch["injection_locations"] = injection_notes
    return {"static_findings": kept, "errors": errors, "scratchpad": scratch}
