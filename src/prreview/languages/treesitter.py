"""Thin, cached wrappers around the tree-sitter grammars."""

from __future__ import annotations

from functools import cache

import tree_sitter_javascript
import tree_sitter_python
import tree_sitter_typescript
from tree_sitter import Language as TSLanguage
from tree_sitter import Node, Parser


@cache
def _language(name: str) -> TSLanguage:
    match name:
        case "python":
            return TSLanguage(tree_sitter_python.language())
        case "javascript":
            return TSLanguage(tree_sitter_javascript.language())
        case "typescript":
            return TSLanguage(tree_sitter_typescript.language_typescript())
        case "tsx":
            return TSLanguage(tree_sitter_typescript.language_tsx())
    raise ValueError(f"unsupported grammar: {name}")


def parse(source: str, grammar: str) -> Node:
    parser = Parser(_language(grammar))
    return parser.parse(source.encode("utf-8", errors="replace")).root_node


def text(node: Node | None) -> str:
    if node is None or node.text is None:
        return ""
    return node.text.decode("utf-8", errors="replace")


def lines(node: Node) -> tuple[int, int]:
    """1-based inclusive line span."""
    return node.start_point.row + 1, node.end_point.row + 1


def header(node: Node, body_field: str = "body") -> str:
    """Declaration text up to (excluding) its body, collapsed to one line."""
    body = node.child_by_field_name(body_field)
    raw = text(node)
    if body is not None:
        raw = raw[: body.start_byte - node.start_byte]
    return " ".join(raw.split())[:300]
