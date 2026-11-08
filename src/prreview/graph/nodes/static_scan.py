"""Static analysis: SAST + secrets in the sandbox, Trojan Source + SCA in the worker."""

from __future__ import annotations

from typing import Any

from langgraph.runtime import Runtime

from prreview.domain.fingerprint import compute_fingerprint, short_id
from prreview.domain.models import Evidence, EvidenceKind, Finding, FindingSource, Location, Severity
from prreview.domain.owasp import owasp_for_cwes
from prreview.graph.context import ReviewContext
from prreview.graph.state import ReviewState
from prreview.guardrails.injection import InjectionHit, detect_injection
from prreview.logging import get_logger
from prreview.sandbox.client import SandboxError
from prreview.sandbox.protocol import StaticScanSpec
from prreview.tools import parse_tool_outputs
from prreview.tools.osv import dependency_changes
from prreview.tools.trojan_source import scan_trojan_source

log = get_logger(__name__)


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


def on_changed_lines(finding: Finding, added: dict[str, set[int]]) -> bool:
    if finding.source is FindingSource.SCA:
        return True
    lines = added.get(finding.location.path)
    if not lines:
        return False
    span = range(finding.location.start_line, finding.location.last_line + 1)
    return any(line in lines for line in span)


async def static_scan(state: ReviewState, runtime: Runtime[ReviewContext]) -> dict[str, Any]:
    ctx = runtime.context
    pr = state["pr"]
    files = [f for f in state.get("changed_files", []) if f.reviewable]
    added = {f.path: set(f.added_lines) for f in files}
    findings: list[Finding] = []
    errors: list[str] = []

    for changed in files:
        content = state.get("head_contents", {}).get(changed.path)
        if content is not None:
            findings.extend(scan_trojan_source(changed.path, content, set(changed.added_lines)))

    if ctx.sandbox is not None and files:
        try:
            archive = await ctx.github.download_tarball(pr.owner, pr.repo, pr.head_sha)
            outputs = await ctx.sandbox.static_scan(
                installation_id=pr.installation_id,
                archive=archive,
                spec=StaticScanSpec(
                    paths=[f.path for f in files],
                    languages=sorted({f.language for f in files if f.language}),
                ),
            )
            parsed, tool_errors = parse_tool_outputs(outputs)
            findings.extend(parsed)
            errors.extend(f"static_scan: {e}" for e in tool_errors)
        except (SandboxError, OSError) as exc:
            log.warning("static_scan_unavailable", error=str(exc))
            errors.append(f"static_scan: sandbox unavailable ({exc.__class__.__name__}); SAST skipped")
    elif ctx.sandbox is None:
        errors.append("static_scan: no sandbox configured; SAST skipped")

    dependency_files = state.get("dependency_files", {})
    if ctx.osv is not None and dependency_files:
        changes = {
            path: dependency_changes(path, pair.get("base"), pair.get("head"))
            for path, pair in dependency_files.items()
        }
        changes = {p: c for p, c in changes.items() if c}
        if changes:
            try:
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
