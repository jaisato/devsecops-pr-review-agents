"""Parse GitHub per-file patches into changed line numbers and apply review filters."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from prreview.diff.lines import split_lines
from prreview.domain.models import ChangedFile, FileStatus, Language
from prreview.repo_config import RepoConfig

_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

EXTENSIONS: dict[str, Language] = {
    ".py": Language.PYTHON,
    ".pyi": Language.PYTHON,
    ".js": Language.JAVASCRIPT,
    ".mjs": Language.JAVASCRIPT,
    ".cjs": Language.JAVASCRIPT,
    ".jsx": Language.JAVASCRIPT,
    ".ts": Language.TYPESCRIPT,
    ".mts": Language.TYPESCRIPT,
    ".cts": Language.TYPESCRIPT,
    ".tsx": Language.TYPESCRIPT,
}

# "Generated" is only trusted from the base version's own header: a comment line among the first lines
# of the file that the pull request leaves unchanged (a context line). Markers on added lines, in new
# files, further down the file or outside comments are written by the PR author and are ignored.
GENERATED_HEADER_LINES = 10
_GENERATED_HEADER = re.compile(
    r"^\s*(?:#|//|/\*|\*|<!--|--|;|\"\"\"|\'\'\')(?=.*(?:@generated\b|\bdo not edit\b|\bauto-?generated\b|\bautomatically generated\b))",
    re.IGNORECASE,
)
# Patch text kept per added line for the hotspot heuristics; longer lines are cut (regex cost stays bounded).
MAX_ADDED_TEXT = 2000


@dataclass
class PatchLines:
    added: list[int] = field(default_factory=list)
    removed: list[int] = field(default_factory=list)
    # head line -> text, for hotspot heuristics without re-fetching content
    added_text: dict[int, str] = field(default_factory=dict)
    # (first, last) head-side line range of each hunk: GitHub rejects multi-line comments across hunks
    hunks: list[tuple[int, int]] = field(default_factory=list)
    # Head lines on either side of each deleted block: where a deletion (e.g. a removed check) is reviewed
    deletion_anchors: list[int] = field(default_factory=list)
    # base line -> text of removed lines, shown to the security agent next to the new version
    removed_text: dict[int, str] = field(default_factory=dict)

    def hunk_of(self, line: int) -> int | None:
        return next((i for i, (first, last) in enumerate(self.hunks) if first <= line <= last), None)

    def same_hunk(self, first: int, last: int) -> bool:
        index = self.hunk_of(first)
        return index is not None and index == self.hunk_of(last)


def detect_language(path: str) -> Language | None:
    return EXTENSIONS.get(PurePosixPath(path).suffix.lower())


def parse_patch(patch: str | None) -> PatchLines:
    result = PatchLines()
    if not patch:
        return result
    base_line = head_line = 0
    for raw in split_lines(patch):
        hunk = _HUNK_RE.match(raw)
        if hunk:
            base_line = int(hunk.group(1))
            head_line = int(hunk.group(3))
            size = int(hunk.group(4) or 1)
            if size:
                result.hunks.append((head_line, head_line + size - 1))
            continue
        if raw.startswith("\\"):
            continue
        if raw.startswith("+"):
            result.added.append(head_line)
            result.added_text[head_line] = raw[1 : MAX_ADDED_TEXT + 1]
            head_line += 1
        elif raw.startswith("-"):
            result.removed.append(base_line)
            result.removed_text[base_line] = raw[1 : MAX_ADDED_TEXT + 1]
            for anchor in (head_line - 1, head_line):
                if anchor >= 1 and anchor not in result.deletion_anchors:
                    result.deletion_anchors.append(anchor)
            base_line += 1
        else:
            base_line += 1
            head_line += 1
    return result


_STATUS = {
    "added": FileStatus.ADDED,
    "removed": FileStatus.REMOVED,
    "modified": FileStatus.MODIFIED,
    "changed": FileStatus.MODIFIED,
    "renamed": FileStatus.RENAMED,
    "copied": FileStatus.ADDED,
}


def build_changed_file(raw: dict, config: RepoConfig) -> tuple[ChangedFile, PatchLines]:
    """Convert one entry of ``GET /pulls/{n}/files`` into a ``ChangedFile``."""
    path: str = raw["filename"]
    patch: str | None = raw.get("patch")
    lines = parse_patch(patch)
    language = detect_language(path)
    changed = ChangedFile(
        path=path,
        previous_path=raw.get("previous_filename"),
        status=_STATUS.get(raw.get("status", "modified"), FileStatus.MODIFIED),
        language=language,
        additions=int(raw.get("additions", 0)),
        deletions=int(raw.get("deletions", 0)),
        added_lines=lines.added,
        removed_lines=lines.removed,
        deletion_anchors=sorted(lines.deletion_anchors),
        patch=patch,
        skipped_reason=_skip_reason(path, patch, language, raw, config),
    )
    return changed, lines


def _skip_reason(path: str, patch: str | None, language: Language | None, raw: dict, config: RepoConfig) -> str | None:
    if not config.path_included(path):
        return "excluded by path filters"
    if raw.get("status") == "removed":
        return "file removed"
    if language is None:
        return "unsupported language"
    if language not in config.languages:
        return "language disabled in repo config"
    if patch is None:
        has_changes = int(raw.get("changes", 0)) > 0
        return "patch unavailable (too large)" if has_changes else "binary or empty change"
    if raw.get("status") not in ("added", "copied") and _generated_in_base(patch):
        return "generated file (marker in the base version's header)"
    return None


def _generated_in_base(patch: str) -> bool:
    base_line = 0
    for raw in split_lines(patch):
        hunk = _HUNK_RE.match(raw)
        if hunk:
            base_line = int(hunk.group(1))
        elif raw.startswith(" "):
            if base_line > GENERATED_HEADER_LINES:
                return False
            if _GENERATED_HEADER.match(raw[1:]):
                return True
            base_line += 1
        elif raw.startswith("-"):
            base_line += 1
        if base_line > GENERATED_HEADER_LINES:
            return False
    return False
