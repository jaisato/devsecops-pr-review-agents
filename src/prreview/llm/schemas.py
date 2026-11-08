"""Closed-vocabulary output schemas for every LLM call (Pydantic v2 -> JSON schema).

Closed enums and bounded lengths are part of the prompt-injection defence: a model that
has been manipulated still cannot emit arbitrary verdicts or unbounded text.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

SeverityLiteral = Literal["critical", "high", "medium", "low", "info"]

Category = Literal[
    "sql_injection",
    "command_injection",
    "code_injection",
    "xss",
    "template_injection",
    "path_traversal",
    "ssrf",
    "open_redirect",
    "insecure_deserialization",
    "broken_access_control",
    "authentication",
    "weak_cryptography",
    "hardcoded_secret",
    "race_condition",
    "business_logic",
    "prompt_injection",
    "input_validation",
    "denial_of_service",
    "information_disclosure",
    "security_misconfiguration",
    "supply_chain",
    "error_handling",
    "other",
]


class SymbolRisk(BaseModel):
    path: str
    qualified_name: str
    risk: Literal["high", "medium", "low"]
    reasons: list[str] = Field(default_factory=list, max_length=3)


class DiffTriage(BaseModel):
    intent: str = Field(description="What the pull request changes, in at most 3 sentences.", max_length=600)
    security_relevant: bool
    risky_symbols: list[SymbolRisk] = Field(default_factory=list, max_length=20)


class LLMFinding(BaseModel):
    path: str
    line: int = Field(ge=1, description="Line number in the NEW version of the file.")
    end_line: int | None = None
    title: str = Field(max_length=140)
    category: Category
    cwe: str = Field(description="Most specific CWE id, e.g. CWE-89.", pattern=r"^CWE-\d{1,5}$")
    severity: SeverityLiteral
    confidence: float = Field(ge=0.0, le=1.0)
    description: str = Field(max_length=1500)
    exploit_scenario: str = Field(max_length=800)
    remediation: str = Field(max_length=1000)
    suggested_fix: str | None = Field(
        default=None,
        description="Replacement code for lines line..end_line of the new file, or null.",
        max_length=2000,
    )
    confirms_static_ids: list[str] = Field(default_factory=list, max_length=10)
    testable: bool = Field(description="True if a unit test can demonstrate the issue.")


class StaticVerdict(BaseModel):
    static_id: str
    verdict: Literal["true_positive", "false_positive", "uncertain"]
    reason: str = Field(max_length=400)


class SecurityReviewOutput(BaseModel):
    findings: list[LLMFinding] = Field(default_factory=list, max_length=25)
    static_verdicts: list[StaticVerdict] = Field(default_factory=list, max_length=50)
    injection_attempt_detected: bool = False
    notes: str = Field(default="", max_length=600)


class GeneratedTestFile(BaseModel):
    test_code: str = Field(max_length=12000)
    rationale: str = Field(max_length=600)
    expects_failure_on_head: bool = Field(
        description="True only for proof-of-concept tests expected to FAIL while the vulnerability exists."
    )


class FailureVerdict(BaseModel):
    test_id: str
    verdict: Literal["test_bug", "product_bug", "environment", "inconclusive"]
    confidence: float = Field(ge=0.0, le=1.0)
    explanation: str = Field(max_length=500)


class FailureClassificationOutput(BaseModel):
    verdicts: list[FailureVerdict] = Field(default_factory=list, max_length=50)


class ReviewSummary(BaseModel):
    summary: str = Field(max_length=1200)
    highlights: list[str] = Field(default_factory=list, max_length=5)
