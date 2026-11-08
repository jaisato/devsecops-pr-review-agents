"""Core domain models shared by every agent, tool wrapper and publisher.

Every model is a frozen-ish Pydantic v2 model so that it serialises cleanly into the
LangGraph checkpoint (JSON/msgpack) and into the audit log.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Language(StrEnum):
    PYTHON = "python"
    JAVASCRIPT = "javascript"
    TYPESCRIPT = "typescript"

    @property
    def ecosystem(self) -> Literal["python", "node"]:
        return "python" if self is Language.PYTHON else "node"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    def at_least(self, other: Severity) -> bool:
        return self.rank >= other.rank

    def downgraded(self) -> Severity:
        order = sorted(Severity, key=lambda s: s.rank)
        return order[max(0, order.index(self) - 1)]


_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class FindingSource(StrEnum):
    SAST = "sast"
    SECRETS = "secrets"
    SCA = "sca"
    LLM = "llm"
    SANDBOX = "sandbox"


class EvidenceKind(StrEnum):
    SAST_HIGH_CONFIDENCE = "sast_high_confidence"
    SAST = "sast"
    LLM_CONFIRMED_SAST = "llm_confirmed_sast"
    POC_REPRODUCED = "poc_reproduced"
    SECRET_VERIFIED = "secret_verified"  # noqa: S105 - enum label, not a credential  # nosec B105
    KNOWN_VULNERABLE_DEPENDENCY = "known_vulnerable_dependency"
    TROJAN_SOURCE = "trojan_source"
    LLM_REASONING = "llm_reasoning"


DETERMINISTIC_EVIDENCE: frozenset[EvidenceKind] = frozenset(
    {
        EvidenceKind.SAST_HIGH_CONFIDENCE,
        EvidenceKind.POC_REPRODUCED,
        EvidenceKind.SECRET_VERIFIED,
        EvidenceKind.KNOWN_VULNERABLE_DEPENDENCY,
        EvidenceKind.TROJAN_SOURCE,
    }
)


class Evidence(BaseModel):
    model_config = ConfigDict(frozen=True)

    kind: EvidenceKind
    detail: str
    ref: str | None = None

    @property
    def deterministic(self) -> bool:
        return self.kind in DETERMINISTIC_EVIDENCE


class Location(BaseModel):
    model_config = ConfigDict(frozen=True)

    path: str
    start_line: int = Field(ge=1)
    end_line: int | None = None

    @property
    def last_line(self) -> int:
        return self.end_line or self.start_line


class Finding(BaseModel):
    """A single security or correctness issue, from any agent or tool."""

    id: str
    source: FindingSource
    tool: str
    rule_id: str | None = None
    title: str
    description: str
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    cwe: list[str] = Field(default_factory=list)
    owasp: list[str] = Field(default_factory=list)
    location: Location
    snippet: str | None = None
    remediation: str | None = None
    suggestion: str | None = None
    evidence: list[Evidence] = Field(default_factory=list)
    needs_verification: bool = False
    related_ids: list[str] = Field(default_factory=list)
    fingerprint: str = ""

    @property
    def has_deterministic_evidence(self) -> bool:
        return any(e.deterministic for e in self.evidence)


class FileStatus(StrEnum):
    ADDED = "added"
    MODIFIED = "modified"
    REMOVED = "removed"
    RENAMED = "renamed"


class ChangedFile(BaseModel):
    path: str
    previous_path: str | None = None
    status: FileStatus
    language: Language | None = None
    additions: int = 0
    deletions: int = 0
    added_lines: list[int] = Field(default_factory=list)
    removed_lines: list[int] = Field(default_factory=list)
    # Head lines next to deleted blocks: a pull request that only removes code (a check, a guard) is reviewed there
    deletion_anchors: list[int] = Field(default_factory=list)
    patch: str | None = None
    skipped_reason: str | None = None

    @property
    def reviewable(self) -> bool:
        return self.skipped_reason is None and self.status is not FileStatus.REMOVED


class SymbolKind(StrEnum):
    FUNCTION = "function"
    METHOD = "method"
    CLASS = "class"
    MODULE = "module"


class ChangeKind(StrEnum):
    ADDED = "added"
    MODIFIED = "modified"
    DELETED = "deleted"


class ChangedSymbol(BaseModel):
    path: str
    language: Language
    name: str
    qualified_name: str
    kind: SymbolKind
    change: ChangeKind
    start_line: int
    end_line: int
    changed_lines: list[int] = Field(default_factory=list)
    signature: str | None = None
    source: str = ""
    base_source: str | None = None
    exported: bool = True


class HotspotCategory(StrEnum):
    SQL = "sql"
    COMMAND_EXEC = "command_exec"
    CODE_EVAL = "code_eval"
    DESERIALIZATION = "deserialization"
    FILESYSTEM = "filesystem"
    SSRF = "ssrf"
    CRYPTO = "crypto"
    AUTHZ = "authz"
    TEMPLATE_XSS = "template_xss"
    LLM_PROMPT = "llm_prompt"
    REGEX = "regex"
    CONCURRENCY = "concurrency"


class Hotspot(BaseModel):
    path: str
    line: int
    category: HotspotCategory
    snippet: str
    symbol: str | None = None


class TestPurpose(StrEnum):
    FUNCTIONAL = "functional"
    POC = "poc"


class GeneratedTest(BaseModel):
    id: str
    path: str
    language: Language
    framework: str
    purpose: TestPurpose
    target_symbol: str
    hypothesis_id: str | None = None
    content: str
    iteration: int = 0
    rationale: str = ""


class TestOutcome(StrEnum):
    PASSED = "passed"
    FAILED = "failed"
    ERROR = "error"
    SKIPPED = "skipped"


FailureKind = Literal["assertion", "import", "syntax", "timeout", "fixture", "other"]


class TestCaseResult(BaseModel):
    test_id: str
    file: str
    outcome: TestOutcome
    failure_kind: FailureKind | None = None
    message: str = ""
    traceback: str = ""


Snapshot = Literal["head", "base"]


class SandboxRun(BaseModel):
    snapshot: Snapshot
    install_ok: bool
    exit_code: int | None = None
    timed_out: bool = False
    cases: list[TestCaseResult] = Field(default_factory=list)
    changed_line_coverage: float | None = None
    log_tail: str = ""
    duration_s: float = 0.0
    error: str | None = None

    def case_for(self, test_file: str) -> list[TestCaseResult]:
        return [c for c in self.cases if c.file == test_file]


class ExploitHypothesis(BaseModel):
    id: str
    finding_id: str
    path: str
    symbol: str
    cwe: str
    attack: str
    expected_secure_behavior: str


class ReviewEvent(StrEnum):
    COMMENT = "COMMENT"
    REQUEST_CHANGES = "REQUEST_CHANGES"


class CheckConclusion(StrEnum):
    SUCCESS = "success"
    NEUTRAL = "neutral"
    FAILURE = "failure"
    ACTION_REQUIRED = "action_required"
    SKIPPED = "skipped"
    CANCELLED = "cancelled"


class PullRequestRef(BaseModel):
    """Identity of the pull request under review (immutable for a review run)."""

    model_config = ConfigDict(frozen=True)

    installation_id: int
    repo_id: int
    owner: str
    repo: str
    number: int
    head_sha: str
    base_sha: str
    base_ref: str
    head_ref: str = ""
    title: str = ""
    body: str = ""
    author: str = ""
    draft: bool = False
    private: bool = True
    html_url: str = ""

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.repo}"

    @property
    def thread_id(self) -> str:
        return f"{self.repo_id}:{self.number}:{self.head_sha}"
