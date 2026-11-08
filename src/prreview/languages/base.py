"""Language adapter contract and registry (Python, JavaScript, TypeScript)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from prreview.domain.models import ChangedSymbol, ChangeKind, Language, SymbolKind

MODULE_SYMBOL = "<module>"


@dataclass(frozen=True)
class SymbolInfo:
    name: str
    qualified_name: str
    kind: SymbolKind
    start_line: int
    end_line: int
    signature: str
    exported: bool
    source: str

    @property
    def span(self) -> int:
        return self.end_line - self.start_line


@dataclass(frozen=True)
class TestFramework:
    name: str  # pytest | vitest | jest | node-test
    ecosystem: str  # python | node
    package_manager: str | None = None  # uv/pip | npm/pnpm/yarn
    typescript: bool = False
    test_dir: str | None = None


@dataclass
class RepoSnapshotInfo:
    """Light-weight view of the repository used for framework detection and few-shot."""

    paths: list[str] = field(default_factory=list)
    manifests: dict[str, str] = field(default_factory=dict)

    def has(self, path: str) -> bool:
        return path in self.paths


class LanguageAdapter(Protocol):
    languages: tuple[Language, ...]

    def extract_symbols(self, source: str, language: Language) -> list[SymbolInfo]: ...

    def detect_framework(self, repo: RepoSnapshotInfo) -> TestFramework: ...

    def test_path_for(self, source_path: str, symbol: str, framework: TestFramework) -> str: ...

    def import_hint(self, source_path: str, test_path: str, repo: RepoSnapshotInfo) -> str: ...


def innermost_symbol(symbols: list[SymbolInfo], line: int) -> SymbolInfo | None:
    candidates = [s for s in symbols if s.start_line <= line <= s.end_line]
    return min(candidates, key=lambda s: s.span) if candidates else None


def map_changes_to_symbols(
    *,
    path: str,
    language: Language,
    head_symbols: list[SymbolInfo],
    base_symbols: list[SymbolInfo],
    added_lines: list[int],
    removed_lines: list[int],
    max_source_chars: int = 6000,
) -> list[ChangedSymbol]:
    """Attribute each changed line to its innermost enclosing symbol."""
    base_by_name = {s.qualified_name: s for s in base_symbols}
    head_by_name = {s.qualified_name: s for s in head_symbols}
    touched: dict[str, list[int]] = {}
    module_lines: list[int] = []
    for line in added_lines:
        sym = innermost_symbol(head_symbols, line)
        if sym is None:
            module_lines.append(line)
        else:
            touched.setdefault(sym.qualified_name, []).append(line)

    deleted_names: dict[str, list[int]] = {}
    for line in removed_lines:
        sym = innermost_symbol(base_symbols, line)
        if sym is None:
            continue
        if sym.qualified_name in head_by_name:
            touched.setdefault(sym.qualified_name, [])
        else:
            deleted_names.setdefault(sym.qualified_name, []).append(line)

    result: list[ChangedSymbol] = []
    for name, lines in touched.items():
        head = head_by_name[name]
        base = base_by_name.get(name)
        result.append(
            ChangedSymbol(
                path=path,
                language=language,
                name=head.name,
                qualified_name=name,
                kind=head.kind,
                change=ChangeKind.MODIFIED if base else ChangeKind.ADDED,
                start_line=head.start_line,
                end_line=head.end_line,
                changed_lines=sorted(lines),
                signature=head.signature,
                source=head.source[:max_source_chars],
                base_source=base.source[:max_source_chars] if base else None,
                exported=head.exported,
            )
        )
    for name, lines in deleted_names.items():
        base = base_by_name[name]
        result.append(
            ChangedSymbol(
                path=path,
                language=language,
                name=base.name,
                qualified_name=name,
                kind=base.kind,
                change=ChangeKind.DELETED,
                start_line=base.start_line,
                end_line=base.end_line,
                changed_lines=sorted(lines),
                signature=base.signature,
                source="",
                base_source=base.source[:max_source_chars],
                exported=base.exported,
            )
        )
    if module_lines:
        result.append(
            ChangedSymbol(
                path=path,
                language=language,
                name=MODULE_SYMBOL,
                qualified_name=MODULE_SYMBOL,
                kind=SymbolKind.MODULE,
                change=ChangeKind.MODIFIED,
                start_line=min(module_lines),
                end_line=max(module_lines),
                changed_lines=sorted(module_lines),
                source="",
            )
        )
    return _drop_redundant_classes(result)


def _drop_redundant_classes(symbols: list[ChangedSymbol]) -> list[ChangedSymbol]:
    """A class whose only changes are inside already-listed methods adds no signal."""
    return [
        s
        for s in symbols
        if not (s.kind is SymbolKind.CLASS and s.change is ChangeKind.MODIFIED and not s.changed_lines)
    ]
