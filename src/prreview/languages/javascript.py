"""JavaScript / TypeScript adapter: symbols, Vitest/Jest/node:test detection, imports."""

from __future__ import annotations

import json
import os
import re
from pathlib import PurePosixPath

from tree_sitter import Node

from prreview.domain.models import Language, SymbolKind
from prreview.languages import treesitter as ts
from prreview.languages.base import RepoSnapshotInfo, SymbolInfo, TestFramework

_FUNCTION_VALUES = {"arrow_function", "function_expression", "function", "generator_function"}
_CLASS_TYPES = {"class_declaration", "abstract_class_declaration", "class"}


class JavaScriptAdapter:
    languages = (Language.JAVASCRIPT, Language.TYPESCRIPT)

    def extract_symbols(self, source: str, language: Language, *, tsx: bool = False) -> list[SymbolInfo]:
        grammar = "javascript"
        if language is Language.TYPESCRIPT:
            grammar = "tsx" if tsx else "typescript"
        root = ts.parse(source, grammar)
        out: list[SymbolInfo] = []
        self._walk(root, [], out, exported=False, in_class=False)
        return out

    def extract_for_path(self, source: str, path: str, language: Language) -> list[SymbolInfo]:
        return self.extract_symbols(
            source, language, tsx=path.endswith((".tsx", ".jsx")) and language is Language.TYPESCRIPT
        )

    def _add(
        self,
        out: list[SymbolInfo],
        *,
        name: str,
        scope: list[str],
        kind: SymbolKind,
        outer: Node,
        decl: Node,
        exported: bool,
    ) -> None:
        start, end = ts.lines(outer)
        out.append(
            SymbolInfo(
                name=name,
                qualified_name=".".join([*scope, name]),
                kind=kind,
                start_line=start,
                end_line=end,
                signature=ts.header(decl),
                exported=exported,
                source=ts.text(outer),
            )
        )

    def _walk(self, node: Node, scope: list[str], out: list[SymbolInfo], *, exported: bool, in_class: bool) -> None:
        for child in node.children:
            kind = child.type
            if kind == "export_statement":
                self._walk(child, scope, out, exported=True, in_class=in_class)
                continue
            if kind in {"function_declaration", "generator_function_declaration"}:
                name = ts.text(child.child_by_field_name("name")) or "default"
                self._add(
                    out, name=name, scope=scope, kind=SymbolKind.FUNCTION, outer=child, decl=child, exported=exported
                )
                self._walk_body(child, [*scope, name], out)
            elif kind in _CLASS_TYPES:
                name = ts.text(child.child_by_field_name("name")) or "default"
                self._add(
                    out, name=name, scope=scope, kind=SymbolKind.CLASS, outer=child, decl=child, exported=exported
                )
                body = child.child_by_field_name("body")
                if body is not None:
                    self._walk(body, [*scope, name], out, exported=exported, in_class=True)
            elif kind == "method_definition" and in_class:
                name = ts.text(child.child_by_field_name("name"))
                self._add(
                    out, name=name, scope=scope, kind=SymbolKind.METHOD, outer=child, decl=child, exported=exported
                )
            elif kind in {"public_field_definition", "field_definition"} and in_class:
                value = child.child_by_field_name("value")
                name_node = child.child_by_field_name("name") or child.child_by_field_name("property")
                if value is not None and value.type in _FUNCTION_VALUES:
                    self._add(
                        out,
                        name=ts.text(name_node),
                        scope=scope,
                        kind=SymbolKind.METHOD,
                        outer=child,
                        decl=value,
                        exported=exported,
                    )
            elif kind in {"lexical_declaration", "variable_declaration"}:
                for declarator in child.children:
                    if declarator.type != "variable_declarator":
                        continue
                    value = declarator.child_by_field_name("value")
                    if value is None:
                        continue
                    name = ts.text(declarator.child_by_field_name("name"))
                    if value.type in _FUNCTION_VALUES:
                        self._add(
                            out,
                            name=name,
                            scope=scope,
                            kind=SymbolKind.FUNCTION,
                            outer=child,
                            decl=value,
                            exported=exported,
                        )
                        self._walk_body(value, [*scope, name], out)
                    elif value.type in _CLASS_TYPES:
                        self._add(
                            out,
                            name=name,
                            scope=scope,
                            kind=SymbolKind.CLASS,
                            outer=child,
                            decl=value,
                            exported=exported,
                        )
            elif kind == "expression_statement":
                self._commonjs(child, scope, out)
            elif kind in {"statement_block", "program"}:
                self._walk(child, scope, out, exported=exported, in_class=in_class)

    def _walk_body(self, fn: Node, scope: list[str], out: list[SymbolInfo]) -> None:
        body = fn.child_by_field_name("body")
        if body is not None and body.type == "statement_block":
            self._walk(body, scope, out, exported=False, in_class=False)

    def _commonjs(self, stmt: Node, scope: list[str], out: list[SymbolInfo]) -> None:
        """``module.exports.foo = function () {}`` / ``exports.foo = () => {}``."""
        expr = stmt.children[0] if stmt.children else None
        if expr is None or expr.type != "assignment_expression":
            return
        left, right = expr.child_by_field_name("left"), expr.child_by_field_name("right")
        if left is None or right is None or right.type not in _FUNCTION_VALUES:
            return
        target = ts.text(left)
        if not re.match(r"^(module\.)?exports(\.\w+)?$", target):
            return
        name = target.rsplit(".", 1)[-1] if target.count(".") >= 1 and not target.endswith("exports") else "default"
        self._add(out, name=name, scope=scope, kind=SymbolKind.FUNCTION, outer=stmt, decl=right, exported=True)

    def detect_framework(self, repo: RepoSnapshotInfo) -> TestFramework:
        pkg: dict = {}
        if "package.json" in repo.manifests:
            try:
                pkg = json.loads(repo.manifests["package.json"])
            except json.JSONDecodeError:
                pkg = {}
        deps: dict = {}
        # package.json comes from the pull request: tolerate any JSON shape instead of failing the review.
        for section in ("dependencies", "devDependencies"):
            value = pkg.get(section) if isinstance(pkg, dict) else None
            if isinstance(value, dict):
                deps.update(value)
        if "vitest" in deps:
            name = "vitest"
        elif "jest" in deps or "ts-jest" in deps:
            name = "jest"
        else:
            name = "node-test"
        if repo.has("pnpm-lock.yaml"):
            manager = "pnpm"
        elif repo.has("yarn.lock"):
            manager = "yarn"
        else:
            manager = "npm"
        typescript = repo.has("tsconfig.json") or "typescript" in deps
        test_dir = next(
            (d for d in ("test", "tests", "__tests__") if any(p.startswith(d + "/") for p in repo.paths)),
            None,
        )
        return TestFramework(
            name=name, ecosystem="node", package_manager=manager, typescript=typescript, test_dir=test_dir
        )

    def test_path_for(self, source_path: str, symbol: str, framework: TestFramework) -> str:
        path = PurePosixPath(source_path)
        safe = re.sub(r"[^A-Za-z0-9_]", "_", symbol).strip("_").lower() or "module"
        ext = ".ts" if path.suffix in {".ts", ".tsx", ".mts", ".cts"} else ".js"
        if path.suffix == ".mjs":
            ext = ".mjs"
        return str(path.parent / "__ai_tests__" / f"{path.stem}.{safe}.ai.test{ext}")

    def import_hint(self, source_path: str, test_path: str, repo: RepoSnapshotInfo) -> str:
        rel = os.path.relpath(source_path, PurePosixPath(test_path).parent)
        if not rel.startswith("."):
            rel = "./" + rel
        no_ext = re.sub(r"\.(ts|tsx|js|jsx|mjs|cjs|mts|cts)$", "", rel)
        return f"import {{ ... }} from '{no_ext}' (ESM) or require('{no_ext}') (CommonJS); use the same module system as the source file"
