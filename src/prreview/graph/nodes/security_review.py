"""Security agent: parallel (Send fan-out) semantic review per file group."""

from __future__ import annotations

from typing import Any

from langgraph.runtime import Runtime
from langgraph.types import Send

from prreview.diff.lines import line_count, split_lines
from prreview.diff.parser import parse_patch
from prreview.domain.fingerprint import compute_fingerprint, short_id
from prreview.domain.models import (
    ChangedFile,
    ChangedSymbol,
    Evidence,
    EvidenceKind,
    ExploitHypothesis,
    Finding,
    FindingSource,
    Location,
    Severity,
)
from prreview.domain.owasp import normalize_cwe, owasp_for_cwes
from prreview.graph.context import ReviewContext
from prreview.graph.nodes._common import kill_switch_active, usage_entry
from prreview.graph.nodes.evidence_gate import same_location
from prreview.graph.state import FileGroup, ReviewState, SecurityTask
from prreview.guardrails.redact import redact_text
from prreview.guardrails.spotlight import new_nonce, preamble, wrap_untrusted
from prreview.llm.client import LLMError
from prreview.llm.prompts import numbered, render
from prreview.llm.schemas import LLMFinding, SecurityReviewOutput
from prreview.logging import get_logger
from prreview.repo_config import RepoConfig

log = get_logger(__name__)

GROUP_CHAR_BUDGET = 28_000
MAX_FILES_PER_GROUP = 3
SNAP_DISTANCE = 3
UNTESTABLE = {"hardcoded_secret", "supply_chain", "security_misconfiguration"}
RENDER_MAX_LINES = 500
RENDER_CONTEXT = 8
# Rendered lines per slice of a long file: below RENDER_MAX_LINES, so numbered() never cuts a slice short.
SLICE_MAX_LINES = 400


def _file_risk(path: str, state: ReviewState) -> int:
    risk = state.get("scratchpad", {}).get("risk", {})
    score = sum(5 for key, value in risk.items() if key.startswith(path + "::") and value.get("risk") == "high")
    score += sum(2 for key, value in risk.items() if key.startswith(path + "::") and value.get("risk") == "medium")
    score += sum(3 for h in state.get("hotspots", []) if h.path == path)
    score += sum(4 for f in state.get("static_findings", []) if f.location.path == path)
    return score


def slice_changed_lines(content: str, added_lines: list[int]) -> list[list[int]]:
    """Split a file's changed lines into slices whose numbered view (with context) fits one prompt."""
    total = line_count(content)
    lines = sorted(set(added_lines))
    if total <= RENDER_MAX_LINES:
        return [lines]
    slices: list[list[int]] = []
    current: list[int] = []
    shown: set[int] = set()
    for line in lines:
        window = set(range(max(1, line - RENDER_CONTEXT), min(total, line + RENDER_CONTEXT) + 1))
        if current and len(shown) + len(window - shown) > SLICE_MAX_LINES:
            slices.append(current)
            current, shown = [], set()
        current.append(line)
        shown |= window
    if current:
        slices.append(current)
    return slices


def _uncovered(group: FileGroup) -> list[str]:
    out = []
    for path in group.paths:
        part = group.focus.get(path)
        out.append(f"{path}, changed lines {part[0]}-{part[-1]}" if part else f"{path}, all changed lines")
    return out


MAX_REMOVED_LINES_SHOWN = 120


def review_lines(changed: ChangedFile) -> list[int]:
    """Added lines plus the lines next to deleted blocks, so a pull request that only removes code is reviewed."""
    return sorted(set(changed.added_lines) | set(changed.deletion_anchors))


def plan_groups(state: ReviewState, max_groups: int) -> tuple[list[FileGroup], list[str]]:
    """Group files, or slices of long files, for the parallel agents; also describe what does not fit."""
    contents = state.get("head_contents", {})
    files = [f for f in state.get("changed_files", []) if f.reviewable and f.path in contents and review_lines(f)]
    files.sort(key=lambda f: (-_file_risk(f.path, state), f.path))
    groups: list[FileGroup] = []
    current: list[str] = []
    size = 0
    for f in files:
        slices = slice_changed_lines(contents[f.path], review_lines(f))
        cost = min(len(contents[f.path]), GROUP_CHAR_BUDGET)
        if current and (len(slices) > 1 or len(current) >= MAX_FILES_PER_GROUP or size + cost > GROUP_CHAR_BUDGET):
            groups.append(FileGroup(group_id=f"g{len(groups) + 1}", paths=current))
            current, size = [], 0
        if len(slices) > 1:
            for part in slices:
                groups.append(FileGroup(group_id=f"g{len(groups) + 1}", paths=[f.path], focus={f.path: part}))
            continue
        current.append(f.path)
        size += cost
    if current:
        groups.append(FileGroup(group_id=f"g{len(groups) + 1}", paths=current))
    skipped = [entry for g in groups[max_groups:] for entry in _uncovered(g)]
    return groups[:max_groups], skipped


async def _suppressed(runtime: Runtime[ReviewContext], repo_id: int) -> list[str]:
    """Findings maintainers dismissed in this repository, as hints for the agent."""
    if runtime.store is None:
        return []
    items = await runtime.store.asearch(("suppressions", str(repo_id)), limit=50)
    hints: list[str] = []
    for item in items:
        title = str(item.value.get("title") or "").strip()
        if not title:
            continue  # dismissed by fingerprint only: nothing to tell the agent
        cwe = item.value.get("cwe") or []
        cwe_text = ", ".join(str(c) for c in cwe) if isinstance(cwe, list) else str(cwe)
        details = ", ".join(part for part in (str(item.value.get("path") or ""), cwe_text) if part)
        hints.append(f"{title} ({details})" if details else title)
    return hints


async def plan_security(state: ReviewState, runtime: Runtime[ReviewContext]) -> dict[str, Any]:
    if await kill_switch_active(runtime.context):
        # The run can no longer publish: skip the agents, the tests and the approval request.
        return {"security_groups": [], "scratchpad": {"kill_switch": True}}
    if state.get("mode") == "sast_only" or not (state.get("config") or RepoConfig()).agents.security:
        return {"security_groups": []}
    max_groups = runtime.context.settings.max_security_groups
    groups, skipped = plan_groups(state, max_groups)
    suppressed = await _suppressed(runtime, state["pr"].repo_id)
    scratch: dict[str, Any] = {"suppressed": suppressed}
    errors: list[str] = []
    if skipped:
        errors.append(
            f"security_review: not shown to the security agent (limit of {max_groups} groups): {'; '.join(skipped)}"
        )
        scratch["coverage_gaps"] = [f"{entry} (review size limit)" for entry in skipped]
    return {"security_groups": groups, "errors": errors, "scratchpad": scratch}


def route_security(state: ReviewState) -> list[Send] | str:
    groups = state.get("security_groups", [])
    if not groups:
        return "route_tests"
    contents = state.get("head_contents", {})
    by_path = {f.path: f for f in state.get("changed_files", [])}
    sends: list[Send] = []
    for group in groups:
        files = []
        for path in group.paths:
            changed = by_path[path]
            files.append(
                {
                    "path": path,
                    "language": changed.language.value if changed.language else "text",
                    "content": contents[path],
                    "added_lines": changed.added_lines,
                    "anchor_lines": review_lines(changed),
                    "focus_lines": group.focus.get(path, review_lines(changed)),
                    "removed": sorted(parse_patch(changed.patch).removed_text.items())[:MAX_REMOVED_LINES_SHOWN],
                    "symbols": [s.model_dump() for s in state.get("changed_symbols", []) if s.path == path],
                }
            )
        task: SecurityTask = {
            "run_id": state["run_id"],
            "pr": state["pr"],
            "mode": state.get("mode", "full"),
            "group": group,
            "files": files,
            "static_findings": [f for f in state.get("static_findings", []) if f.location.path in group.paths],
            "hotspots": [h for h in state.get("hotspots", []) if h.path in group.paths],
            "intent": str(state.get("scratchpad", {}).get("intent", "")),
            "suppressed": list(state.get("scratchpad", {}).get("suppressed", [])),
        }
        sends.append(Send("security_review", task))
    return sends


def _symbol_at(symbols: list[ChangedSymbol], line: int) -> ChangedSymbol | None:
    candidates = [s for s in symbols if s.start_line <= line <= s.end_line and s.kind.value != "module"]
    return min(candidates, key=lambda s: s.end_line - s.start_line) if candidates else None


def convert_finding(
    raw: LLMFinding, files: dict[str, dict[str, Any]], static_by_id: dict[str, Finding]
) -> tuple[Finding | None, str | None]:
    """Deterministic validation of an LLM finding. Returns (finding, rejection_reason)."""
    file = files.get(raw.path)
    if file is None:
        return None, f"unknown path {raw.path!r}"
    total_lines = line_count(file["content"])
    if raw.line > total_lines:
        return None, f"line {raw.line} beyond end of {raw.path}"
    changed = set(file["added_lines"]) | set(file.get("anchor_lines") or [])
    line = raw.line
    if line not in changed:
        nearest = min(changed, key=lambda c: abs(c - line), default=None)
        if nearest is None or abs(nearest - line) > SNAP_DISTANCE:
            return None, f"{raw.path}:{raw.line} is not on a changed line"
        line = nearest
    cwe = normalize_cwe(raw.cwe)
    if cwe is None:
        return None, f"invalid CWE {raw.cwe!r}"
    # A range or fix written for raw.line does not apply to the changed line the finding was moved to.
    snapped = line != raw.line
    end_line = (
        raw.end_line if not snapped and raw.end_line and raw.end_line >= line and raw.end_line - line <= 30 else None
    )
    probe = Finding(
        id="probe",
        source=FindingSource.LLM,
        tool="probe",
        title="",
        description="",
        severity=Severity.INFO,
        confidence=0.0,
        cwe=[cwe],
        location=Location(path=raw.path, start_line=line, end_line=end_line),
    )
    # A confirmation only counts for a static finding at the same place and of the same weakness family.
    confirmed = [
        sid for sid in raw.confirms_static_ids if sid in static_by_id and same_location(probe, static_by_id[sid])
    ]
    evidence = [Evidence(kind=EvidenceKind.LLM_REASONING, detail=redact_text(raw.exploit_scenario)[:400])]
    evidence += [
        Evidence(kind=EvidenceKind.LLM_CONFIRMED_SAST, detail="security agent confirmed static finding", ref=sid)
        for sid in confirmed
    ]
    lines = split_lines(file["content"])
    snippet = "\n".join(lines[line - 1 : (end_line or line)]) if line - 1 < len(lines) else None
    finding = Finding(
        id=f"llm:{short_id(raw.path, line, cwe, raw.title)}",
        source=FindingSource.LLM,
        tool="security-agent",
        rule_id=raw.category,
        title=raw.title,
        description=raw.description,
        severity=Severity(raw.severity),
        confidence=raw.confidence,
        cwe=[cwe],
        owasp=owasp_for_cwes([cwe]),
        location=Location(path=raw.path, start_line=line, end_line=end_line),
        snippet=redact_text(snippet) if snippet else None,
        remediation=raw.remediation,
        suggestion=raw.suggested_fix
        if not snapped and (end_line is None or all(n in changed for n in range(line, end_line + 1)))
        else None,
        evidence=evidence,
        related_ids=confirmed,
    )
    finding.fingerprint = compute_fingerprint(finding)
    return finding, None


def file_view(file: dict[str, Any]) -> str:
    """Heading and numbered source of one file (or of the slice of it this task covers)."""
    reviewed = set(file.get("anchor_lines") or file["added_lines"])
    focus = sorted(set(file.get("focus_lines") or reviewed))
    heading = f"### {file['path']} ({file['language']})"
    if focus and len(focus) < len(reviewed):
        heading += f" [slice: changed lines {focus[0]}-{focus[-1]}; the other changed lines are reviewed separately]"
    body = numbered(file["content"], focus=set(focus), context=RENDER_CONTEXT, max_lines=RENDER_MAX_LINES)
    removed = file.get("removed") or []
    if removed:
        lines = "\n".join(f"-{number:>5}: {text}" for number, text in removed)
        body += (
            "\nRemoved by this pull request (old line numbers, not part of the new version; `>` above also marks "
            f"the lines around each removal, report findings about a removal there):\n{lines}"
        )
    return f"{heading}\n{body}"


async def security_review(task: SecurityTask, runtime: Runtime[ReviewContext]) -> dict[str, Any]:
    ctx = runtime.context
    pr = task["pr"]
    nonce = new_nonce()
    files = {f["path"]: f for f in task["files"]}
    # The path comes from the pull request, so the heading lives inside the untrusted block too.
    rendered = [{"body": wrap_untrusted("file", file_view(f), nonce)} for f in task["files"]]
    try:
        result = await ctx.llm.structured(
            task="security_review",
            tier="strong",
            system=render("security_review", "system", preamble=preamble(nonce)),
            user=render(
                "security_review",
                "user",
                nonce=nonce,
                repo=pr.full_name,
                number=pr.number,
                intent=wrap_untrusted("intent", task["intent"][:600], nonce),
                suppressed=task["suppressed"][:30],
                static_findings=task["static_findings"],
                hotspots=task["hotspots"],
                files=rendered,
            ),
            schema=SecurityReviewOutput,
            metadata={"run_id": task["run_id"], "agent": "security_review", "group": task["group"].group_id},
        )
    except LLMError as exc:
        log.warning("security_review_failed", group=task["group"].group_id, error=str(exc))
        return {"errors": [f"security_review[{task['group'].group_id}]: LLM unavailable ({exc.__class__.__name__})"]}

    output: SecurityReviewOutput = result.value
    static_by_id = {f.id: f for f in task["static_findings"]}
    static_ids = set(static_by_id)
    findings: list[Finding] = []
    hypotheses: list[ExploitHypothesis] = []
    rejected: list[str] = []
    for raw in output.findings:
        finding, reason = convert_finding(raw, files, static_by_id)
        if finding is None:
            rejected.append(reason or "invalid")
            continue
        findings.append(finding)
        symbols = [ChangedSymbol.model_validate(s) for s in files[raw.path]["symbols"]]
        symbol = _symbol_at(symbols, finding.location.start_line)
        if (
            raw.testable
            and symbol is not None
            and finding.severity.at_least(Severity.MEDIUM)
            and raw.category not in UNTESTABLE
        ):
            hypotheses.append(
                ExploitHypothesis(
                    id=f"hyp:{finding.id}",
                    finding_id=finding.id,
                    path=raw.path,
                    symbol=symbol.qualified_name,
                    cwe=finding.cwe[0],
                    attack=redact_text(raw.exploit_scenario),
                    expected_secure_behavior=redact_text(raw.remediation)[:600],
                )
            )
    verdicts = {v.static_id: v.model_dump() for v in output.static_verdicts if v.static_id in static_ids}
    scratch: dict[str, Any] = {"exploit_hypotheses": [h.id for h in hypotheses]}
    if output.injection_attempt_detected:
        scratch["prompt_injection_detected"] = True
    if rejected:
        scratch["rejected_llm_findings"] = rejected
    return {
        "llm_findings": findings,
        "hypotheses": hypotheses,
        "static_verdicts": verdicts,
        "scratchpad": scratch,
        "llm_usage": [usage_entry("security_review", result)],
    }
