"""Per-repository configuration: ``.github/devsecops-review.yml``.

The file is always read from the pull request's BASE branch, never from the head, so a
pull request cannot disable the controls that are reviewing it.
"""

from __future__ import annotations

import fnmatch
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from prreview.domain.models import Language, Severity

CONFIG_PATH = ".github/devsecops-review.yml"

DEFAULT_EXCLUDES = [
    "**/node_modules/**",
    "**/vendor/**",
    "**/dist/**",
    "**/build/**",
    "**/*.min.js",
    "**/*.lock",
    "**/package-lock.json",
    "**/pnpm-lock.yaml",
    "**/yarn.lock",
    "**/poetry.lock",
    "**/uv.lock",
    "**/*.snap",
    "**/__snapshots__/**",
    "**/migrations/versions/**",
]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PathsConfig(_Strict):
    include: list[str] = Field(default_factory=lambda: ["**"])
    exclude: list[str] = Field(default_factory=list)


class AgentsConfig(_Strict):
    security: bool = True
    tests: bool = True


class ReviewConfig(_Strict):
    min_severity_to_comment: Severity = Severity.LOW
    max_inline_comments: int = Field(default=25, ge=1, le=100)
    request_changes_on: Literal["critical", "high", "never"] = "critical"


class LimitsConfig(_Strict):
    max_changed_files: int | None = Field(default=None, ge=1)
    max_changed_lines: int | None = Field(default=None, ge=1)


class RepoConfig(_Strict):
    version: Literal[1] = 1
    enabled: bool = True
    languages: list[Language] = Field(
        default_factory=lambda: [Language.PYTHON, Language.JAVASCRIPT, Language.TYPESCRIPT]
    )
    paths: PathsConfig = Field(default_factory=PathsConfig)
    agents: AgentsConfig = Field(default_factory=AgentsConfig)
    review: ReviewConfig = Field(default_factory=ReviewConfig)
    limits: LimitsConfig = Field(default_factory=LimitsConfig)

    def path_included(self, path: str) -> bool:
        excludes = [*DEFAULT_EXCLUDES, *self.paths.exclude]
        if any(_match(path, pattern) for pattern in excludes):
            return False
        return any(_match(path, pattern) for pattern in self.paths.include)


def _match(path: str, pattern: str) -> bool:
    if fnmatch.fnmatch(path, pattern):
        return True
    # "**/x" should also match "x" at the repository root.
    return pattern.startswith("**/") and fnmatch.fnmatch(path, pattern[3:])


class RepoConfigError(ValueError):
    pass


def parse_repo_config(text: str | None) -> RepoConfig:
    """Parse YAML safely; a missing file means defaults, an invalid one is an error."""
    if text is None or not text.strip():
        return RepoConfig()
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise RepoConfigError(f"invalid YAML in {CONFIG_PATH}: {exc}") from exc
    if data is None:
        return RepoConfig()
    if not isinstance(data, dict):
        raise RepoConfigError(f"{CONFIG_PATH} must be a mapping")
    try:
        return RepoConfig.model_validate(data)
    except ValidationError as exc:
        raise RepoConfigError(f"invalid {CONFIG_PATH}: {exc}") from exc
