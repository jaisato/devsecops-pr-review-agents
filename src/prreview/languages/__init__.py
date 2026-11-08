from __future__ import annotations

from prreview.domain.models import Language
from prreview.languages.base import (
    MODULE_SYMBOL,
    LanguageAdapter,
    RepoSnapshotInfo,
    SymbolInfo,
    TestFramework,
    innermost_symbol,
    map_changes_to_symbols,
)
from prreview.languages.javascript import JavaScriptAdapter
from prreview.languages.python import PythonAdapter

_PYTHON = PythonAdapter()
_JS = JavaScriptAdapter()


def adapter_for(language: Language) -> PythonAdapter | JavaScriptAdapter:
    return _PYTHON if language is Language.PYTHON else _JS


def extract_symbols(source: str, path: str, language: Language) -> list[SymbolInfo]:
    if language is Language.PYTHON:
        return _PYTHON.extract_symbols(source)
    return _JS.extract_for_path(source, path, language)


__all__ = [
    "MODULE_SYMBOL",
    "JavaScriptAdapter",
    "LanguageAdapter",
    "PythonAdapter",
    "RepoSnapshotInfo",
    "SymbolInfo",
    "TestFramework",
    "adapter_for",
    "extract_symbols",
    "innermost_symbol",
    "map_changes_to_symbols",
]
