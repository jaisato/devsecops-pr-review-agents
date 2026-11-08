"""Parsers for test reports written by untrusted code (JUnit XML via defusedxml, Jest JSON)."""

from __future__ import annotations

import json
import re
from typing import Any

from defusedxml import ElementTree

from prreview.domain.models import FailureKind, TestCaseResult, TestOutcome

_KIND_PATTERNS: list[tuple[FailureKind, re.Pattern[str]]] = [
    ("syntax", re.compile(r"SyntaxError|Unexpected token|IndentationError")),
    (
        "import",
        re.compile(
            r"ModuleNotFoundError|ImportError|Cannot find module|ERR_MODULE_NOT_FOUND|does not provide an export named|is not exported|Failed to (load|resolve) (url|import)|is not a function|is not a constructor"
        ),
    ),
    ("fixture", re.compile(r"fixture '[^']+' not found")),
    ("timeout", re.compile(r"Timeout|timed out|TimeoutError")),
    (
        "assertion",
        re.compile(r"AssertionError|assert |expect\(|toBe|toEqual|toThrow|ERR_ASSERTION|AssertionFailedError"),
    ),
]


def failure_kind(text: str) -> FailureKind:
    for kind, pattern in _KIND_PATTERNS:
        if pattern.search(text):
            return kind
    return "other"


def _match_file(candidates: list[str], test_files: list[str]) -> str:
    for test_file in test_files:
        dotted = test_file.removesuffix(".py").replace("/", ".")
        for value in candidates:
            if not value:
                continue
            if test_file in value or value.endswith(test_file) or value == dotted or value.startswith(dotted + "."):
                return test_file
    return test_files[0] if len(test_files) == 1 else ""


def parse_junit(xml_bytes: bytes, test_files: list[str]) -> list[TestCaseResult]:
    root = ElementTree.fromstring(xml_bytes)
    cases: list[TestCaseResult] = []
    for case in root.iter("testcase"):
        attrs = case.attrib
        file = _match_file([attrs.get("file", ""), attrs.get("classname", ""), attrs.get("name", "")], test_files)
        failure = case.find("failure")
        error = case.find("error")
        skipped = case.find("skipped")
        node = failure if failure is not None else error
        if node is not None:
            text = f"{node.attrib.get('type', '')} {node.attrib.get('message', '')}\n{node.text or ''}"
            kind = failure_kind(text)
            outcome = (
                TestOutcome.FAILED
                if failure is not None and kind == "assertion"
                else TestOutcome.ERROR
                if error is not None
                else TestOutcome.FAILED
            )
            cases.append(
                TestCaseResult(
                    test_id=f"{file or attrs.get('classname', '')}::{attrs.get('name', '')}",
                    file=file,
                    outcome=outcome,
                    failure_kind=kind,
                    message=(node.attrib.get("message") or "")[:500],
                    traceback=(node.text or "")[-3000:],
                )
            )
        elif skipped is not None:
            cases.append(
                TestCaseResult(test_id=f"{file}::{attrs.get('name', '')}", file=file, outcome=TestOutcome.SKIPPED)
            )
        else:
            cases.append(
                TestCaseResult(test_id=f"{file}::{attrs.get('name', '')}", file=file, outcome=TestOutcome.PASSED)
            )
    return cases


def parse_jest(json_bytes: bytes, test_files: list[str]) -> list[TestCaseResult]:
    data: dict[str, Any] = json.loads(json_bytes)
    cases: list[TestCaseResult] = []
    for suite in data.get("testResults", []):
        file = _match_file([suite.get("name", ""), suite.get("testFilePath", "")], test_files)
        assertions = suite.get("assertionResults", [])
        if not assertions and suite.get("message"):
            text = str(suite["message"])
            cases.append(
                TestCaseResult(
                    test_id=f"{file}::<suite>",
                    file=file,
                    outcome=TestOutcome.ERROR,
                    failure_kind=failure_kind(text),
                    message=text[:500],
                    traceback=text[-3000:],
                )
            )
        for a in assertions:
            status = a.get("status")
            if status == "passed":
                cases.append(
                    TestCaseResult(test_id=f"{file}::{a.get('fullName', '')}", file=file, outcome=TestOutcome.PASSED)
                )
            elif status == "failed":
                text = "\n".join(a.get("failureMessages", []))
                cases.append(
                    TestCaseResult(
                        test_id=f"{file}::{a.get('fullName', '')}",
                        file=file,
                        outcome=TestOutcome.FAILED,
                        failure_kind=failure_kind(text),
                        message=text[:500],
                        traceback=text[-3000:],
                    )
                )
            else:
                cases.append(
                    TestCaseResult(test_id=f"{file}::{a.get('fullName', '')}", file=file, outcome=TestOutcome.SKIPPED)
                )
    return cases


def python_changed_line_coverage(coverage_json: bytes, changed: dict[str, list[int]]) -> float | None:
    data = json.loads(coverage_json)
    files = data.get("files", {})
    covered = executable = 0
    for path, lines in changed.items():
        entry = files.get(path) or files.get(f"./{path}")
        if entry is None:
            continue
        executed = set(entry.get("executed_lines", []))
        runnable = executed | set(entry.get("missing_lines", []))
        for line in lines:
            if line in runnable:
                executable += 1
                covered += line in executed
    return round(covered / executable, 4) if executable else None


def istanbul_changed_line_coverage(
    coverage_json: bytes, changed: dict[str, list[int]], root: str = "/work/src/"
) -> float | None:
    data = json.loads(coverage_json)
    covered = executable = 0
    by_rel = {k.removeprefix(root): v for k, v in data.items()}
    for path, lines in changed.items():
        entry = by_rel.get(path)
        if entry is None:
            continue
        hits: dict[int, int] = {}
        for sid, loc in entry.get("statementMap", {}).items():
            line = loc["start"]["line"]
            hits[line] = max(hits.get(line, 0), int(entry.get("s", {}).get(sid, 0)))
        for line in lines:
            if line in hits:
                executable += 1
                covered += hits[line] > 0
    return round(covered / executable, 4) if executable else None
