"""Python adapter: tree-sitter symbols, pytest detection and import hints."""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from tree_sitter import Node

from prreview.domain.models import Language, SymbolKind
from prreview.languages import treesitter as ts
from prreview.languages.base import RepoSnapshotInfo, SymbolInfo, TestFramework

AI_TEST_DIR = "tests/ai_generated"


class PythonAdapter:
    languages = (Language.PYTHON,)

    def extract_symbols(self, source: str, language: Language = Language.PYTHON) -> list[SymbolInfo]:
        root = ts.parse(source, "python")
        symbols: list[SymbolInfo] = []
        self._walk(root, [], symbols, in_class=False)
        return symbols

    def _walk(self, node: Node, scope: list[str], out: list[SymbolInfo], *, in_class: bool) -> None:
        for child in node.children:
            target = child
            outer = child
            if child.type == "decorated_definition":
                inner = child.child_by_field_name("definition")
                if inner is None:
                    continue
                target = inner
            if target.type == "function_definition":
                name = ts.text(target.child_by_field_name("name"))
                start, end = ts.lines(outer)
                qualified = ".".join([*scope, name])
                out.append(
                    SymbolInfo(
                        name=name,
                        qualified_name=qualified,
                        kind=SymbolKind.METHOD if in_class else SymbolKind.FUNCTION,
                        start_line=start,
                        end_line=end,
                        signature=ts.header(target),
                        exported=not name.startswith("_") or name.startswith("__"),
                        source=ts.text(outer),
                    )
                )
                body = target.child_by_field_name("body")
                if body is not None:
                    self._walk(body, [*scope, name], out, in_class=False)
            elif target.type == "class_definition":
                name = ts.text(target.child_by_field_name("name"))
                start, end = ts.lines(outer)
                out.append(
                    SymbolInfo(
                        name=name,
                        qualified_name=".".join([*scope, name]),
                        kind=SymbolKind.CLASS,
                        start_line=start,
                        end_line=end,
                        signature=ts.header(target),
                        exported=not name.startswith("_"),
                        source=ts.text(outer),
                    )
                )
                body = target.child_by_field_name("body")
                if body is not None:
                    self._walk(body, [*scope, name], out, in_class=True)
            elif child.type in {"if_statement", "try_statement", "with_statement", "block"}:
                self._walk(child, scope, out, in_class=in_class)

    def detect_framework(self, repo: RepoSnapshotInfo) -> TestFramework:
        manager = "uv" if repo.has("uv.lock") else "pip"
        test_dir = next((d for d in ("tests", "test") if any(p.startswith(d + "/") for p in repo.paths)), None)
        return TestFramework(name="pytest", ecosystem="python", package_manager=manager, test_dir=test_dir)

    def test_path_for(self, source_path: str, symbol: str, framework: TestFramework) -> str:
        stem = PurePosixPath(source_path).stem
        safe = re.sub(r"[^A-Za-z0-9_]", "_", symbol).strip("_").lower() or "module"
        return f"{AI_TEST_DIR}/test_ai_{stem}_{safe}.py"

    def import_hint(self, source_path: str, test_path: str, repo: RepoSnapshotInfo) -> str:
        module, root = module_for_path(source_path, repo)
        where = f" (sys.path root: '{root or '.'}')"
        return f"from {module} import ...{where}"


def module_for_path(source_path: str, repo: RepoSnapshotInfo) -> tuple[str, str]:
    """Return (dotted module, sys.path root) honouring ``__init__.py`` package chains."""
    path = PurePosixPath(source_path)
    parts = list(path.parent.parts)
    package: list[str] = []
    while parts:
        candidate = "/".join(parts)
        if repo.has(f"{candidate}/__init__.py"):
            package.insert(0, parts.pop())
        else:
            break
    root = "/".join(parts)
    if not package and parts and parts[0] == "src":
        root, package = "src", parts[1:]
    elif not package:
        package = parts
        root = ""
    stem = path.stem
    dotted = ".".join([*package, stem]) if stem != "__init__" else ".".join(package)
    return dotted, root
