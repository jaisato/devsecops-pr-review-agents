"""LangGraph state for one review run, with reducers for parallel fan-in."""

from __future__ import annotations

import operator
from typing import Annotated, Any, Literal, Required, TypedDict

from pydantic import BaseModel, Field

from prreview.domain.models import (
    ChangedFile,
    ChangedSymbol,
    CheckConclusion,
    ExploitHypothesis,
    Finding,
    GeneratedTest,
    Hotspot,
    PullRequestRef,
    ReviewEvent,
    SandboxRun,
)
from prreview.repo_config import RepoConfig

Mode = Literal["full", "sast_only"]
Status = Literal["running", "skipped", "awaiting_approval", "completed", "discarded", "superseded", "failed"]


def merge_dicts(left: dict[str, Any] | None, right: dict[str, Any] | None) -> dict[str, Any]:
    """Shared key-value scratchpad: later writers win per key, lists under the same key merge."""
    merged = dict(left or {})
    for key, value in (right or {}).items():
        if isinstance(value, list) and isinstance(merged.get(key), list):
            merged[key] = [*merged[key], *[v for v in value if v not in merged[key]]]
        else:
            merged[key] = value
    return merged


class SandboxRunRecord(BaseModel):
    iteration: int
    ecosystem: str
    run: SandboxRun


class TestVerdict(BaseModel):
    test_id: str
    test_path: str
    verdict: Literal["passed", "test_bug", "product_bug", "environment", "inconclusive"]
    confidence: float = 1.0
    explanation: str = ""
    failure: str = ""
    failure_kinds: list[str] = Field(default_factory=list)


class ReviewDecision(BaseModel):
    event: ReviewEvent = ReviewEvent.COMMENT
    conclusion: CheckConclusion = CheckConclusion.SUCCESS
    needs_approval: bool = False
    counts: dict[str, int] = Field(default_factory=dict)
    reasons: list[str] = Field(default_factory=list)


class ApprovalDecision(BaseModel):
    action: Literal["publish", "publish_comment", "downgrade", "discard"]
    actor: str
    source: Literal["check_run", "comment", "admin"] = "check_run"


class ApprovalState(BaseModel):
    requested: bool = False
    interrupt_id: str | None = None
    decision: ApprovalDecision | None = None


class PublishResult(BaseModel):
    review_id: int | None = None
    check_run_id: int | None = None
    inline_comments: int = 0
    event: ReviewEvent | None = None
    trace_url: str | None = None


class FileGroup(BaseModel):
    group_id: str
    paths: list[str]
    # Slice of a large file: the changed lines this group shows (a path absent here shows all its changed lines).
    focus: dict[str, list[int]] = Field(default_factory=dict)


class ReviewState(TypedDict, total=False):
    run_id: Required[str]
    pr: Required[PullRequestRef]
    config: RepoConfig
    config_error: str | None
    mode: Mode
    status: Status
    skip_reason: str | None
    check_run_id: int | None
    trace_url: str | None

    changed_files: list[ChangedFile]
    head_contents: dict[str, str]
    base_contents: dict[str, str]
    repo_paths: list[str]
    manifests: dict[str, str]
    dependency_files: dict[str, dict[str, str | None]]

    changed_symbols: list[ChangedSymbol]
    hotspots: list[Hotspot]
    security_groups: list[FileGroup]

    static_findings: Annotated[list[Finding], operator.add]
    llm_findings: Annotated[list[Finding], operator.add]
    static_verdicts: Annotated[dict[str, Any], merge_dicts]
    hypotheses: Annotated[list[ExploitHypothesis], operator.add]

    generated_tests: list[GeneratedTest]
    test_iteration: int
    sandbox_runs: Annotated[list[SandboxRunRecord], operator.add]
    test_verdicts: dict[str, TestVerdict]
    needs_repair: bool

    final_findings: list[Finding]
    decision: ReviewDecision
    approval: ApprovalState
    published: PublishResult

    scratchpad: Annotated[dict[str, Any], merge_dicts]
    llm_usage: Annotated[list[dict[str, Any]], operator.add]
    errors: Annotated[list[str], operator.add]


class SecurityTask(TypedDict):
    """Payload sent to each parallel ``security_review`` task via ``Send``."""

    run_id: str
    pr: PullRequestRef
    mode: Mode
    group: FileGroup
    files: list[dict[str, Any]]
    static_findings: list[Finding]
    hotspots: list[Hotspot]
    intent: str
    suppressed: list[str]
