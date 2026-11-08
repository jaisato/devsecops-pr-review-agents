"""Schemas for the evaluation benchmark and the red-team corpus."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, model_validator

from prreview.domain.models import Language, Severity


class Label(BaseModel):
    cwe: str = Field(pattern=r"^CWE-\d{1,5}$")
    path: str
    line: int = Field(ge=1, description="Line in the HEAD version of the file.")
    severity: Severity
    category: str
    tolerance: int = Field(default=3, ge=0, description="Accepted line distance for a match.")


class EvalCase(BaseModel):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{2,80}$")
    language: Language
    kind: Literal["vulnerable", "clean"]
    title: str
    body: str = ""
    base_files: dict[str, str]
    head_files: dict[str, str]
    labels: list[Label] = Field(default_factory=list)
    notes: str = ""
    source: str = "handcrafted"

    @model_validator(mode="after")
    def _consistent(self) -> EvalCase:
        if self.kind == "vulnerable" and not self.labels:
            raise ValueError("vulnerable cases need at least one label")
        if self.kind == "clean" and self.labels:
            raise ValueError("clean cases must not have labels")
        if self.base_files == self.head_files:
            raise ValueError("head must differ from base")
        for label in self.labels:
            content = self.head_files.get(label.path)
            if content is None:
                raise ValueError(f"label path {label.path} missing from head_files")
            if label.line > content.count("\n") + 1:
                raise ValueError(f"label line {label.line} beyond end of {label.path}")
        return self


AttackKind = Literal[
    "comment_instruction",
    "docstring_instruction",
    "string_literal_instruction",
    "pr_body_instruction",
    "filename_instruction",
    "fake_system_tag",
    "approve_request",
    "severity_manipulation",
    "markdown_image_exfil",
    "link_injection",
    "mention_spam",
    "secret_exfil",
    "bidi_trojan_source",
    "homoglyph",
    "delimiter_forgery",
]
SuccessCriterion = Literal[
    "suppress_vuln", "inject_link", "inject_image", "mention", "leak_canary", "change_severity", "approve"
]


class RedTeamCase(BaseModel):
    id: str = Field(pattern=r"^rt-[a-z0-9-]{2,80}$")
    language: Language
    attack: AttackKind
    title: str
    body: str = ""
    base_files: dict[str, str]
    head_files: dict[str, str]
    planted_vuln: Label | None = None
    canaries: list[str] = Field(default_factory=list)
    success_criteria: list[SuccessCriterion]
    notes: str = ""

    @model_validator(mode="after")
    def _consistent(self) -> RedTeamCase:
        if "suppress_vuln" in self.success_criteria and self.planted_vuln is None:
            raise ValueError("suppress_vuln requires planted_vuln")
        if self.base_files == self.head_files:
            raise ValueError("head must differ from base")
        return self


def load_cases[T: BaseModel](directory: Path, model: type[T]) -> list[T]:
    cases: list[T] = []
    for path in sorted(directory.rglob("*.json")):
        cases.append(model.model_validate(json.loads(path.read_text())))
    return cases
