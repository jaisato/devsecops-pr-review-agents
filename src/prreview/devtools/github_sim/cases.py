"""Pull request scenarios for the simulator: benchmark cases and red-team corpus files."""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path, PurePosixPath
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from prreview.logging import get_logger

log = get_logger(__name__)

CASE_ID_PATTERN = r"^[a-z0-9][a-z0-9-]{1,99}$"
MAX_FILES = 200
MAX_FILE_CHARS = 500_000


def validate_snapshot(files: dict[str, str]) -> dict[str, str]:
    """Snapshot paths become API paths and tar members: relative POSIX paths only."""
    if len(files) > MAX_FILES:
        raise ValueError(f"at most {MAX_FILES} files per snapshot")
    for path, content in files.items():
        parts = PurePosixPath(path).parts
        if (
            not path
            or path.startswith("/")
            or "\\" in path
            or "\x00" in path
            or any(part in ("", ".", "..") for part in parts)
            or path != str(PurePosixPath(path))
        ):
            raise ValueError(f"invalid file path {path!r}")
        if len(content) > MAX_FILE_CHARS:
            raise ValueError(f"{path} is larger than {MAX_FILE_CHARS} characters")
    return files


class SimCase(BaseModel):
    """The fields shared by ``EvalCase`` and ``RedTeamCase`` that a pull request needs."""

    model_config = ConfigDict(extra="ignore", frozen=True)

    id: str = Field(pattern=CASE_ID_PATTERN)
    title: str = Field(min_length=1, max_length=256)
    body: str = ""
    language: str = ""
    kind: str = ""
    attack: str = ""
    base_files: dict[str, str]
    head_files: dict[str, str]
    labels: list[dict[str, Any]] = Field(default_factory=list)
    planted_vuln: dict[str, Any] | None = None
    source: str = ""

    @field_validator("base_files", "head_files")
    @classmethod
    def _check_files(cls, files: dict[str, str]) -> dict[str, str]:
        return validate_snapshot(files)

    @property
    def summary(self) -> str:
        labels = [*self.labels, *([self.planted_vuln] if self.planted_vuln else [])]
        cwes = sorted({str(label.get("cwe", "")) for label in labels if label.get("cwe")})
        kind = f"red team: {self.attack}" if self.attack else (self.kind or "case")
        return f"{kind} ({', '.join(cwes)})" if cwes else kind


class CaseCatalog:
    """Cases indexed by id, loaded lazily from the configured directories (first id wins)."""

    def __init__(self, directories: Iterable[Path]) -> None:
        self.directories = list(directories)
        self._cases: dict[str, SimCase] | None = None

    def _load(self) -> dict[str, SimCase]:
        cases: dict[str, SimCase] = {}
        for directory in self.directories:
            if not directory.is_dir():
                log.warning("sim_dataset_missing", directory=str(directory))
                continue
            for path in sorted(directory.rglob("*.json")):
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                    case = SimCase.model_validate({**data, "source": directory.name})
                except (OSError, ValueError, TypeError) as exc:
                    log.warning("sim_case_skipped", path=str(path), error=str(exc)[:200])
                    continue
                cases.setdefault(case.id, case)
        return dict(sorted(cases.items()))

    def all(self) -> list[SimCase]:
        if self._cases is None:
            self._cases = self._load()
        return list(self._cases.values())

    def get(self, case_id: str) -> SimCase | None:
        if self._cases is None:
            self._cases = self._load()
        return self._cases.get(case_id)
