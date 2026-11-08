"""Parsers for test reports written by untrusted code (JUnit XML via defusedxml, Jest JSON).

A failure counts as an ``assertion`` only when the report says the test's own check failed: the exception
type or matcher result says so (pytest's rewritten ``assert``, ``AssertionError``/``ERR_ASSERTION``, Jest
matcher errors) AND, when the report shows where it was raised, it was raised in the test file. Crashes of
the code under test (``KeyError``, ``TypeError``, an ``assert`` guard inside product code, ...) are
``other`` even though the traceback quotes the test's assert line.
"""

from __future__ import annotations

import json
import posixpath
import re
from dataclasses import dataclass
from typing import Any

from defusedxml import ElementTree

from prreview.domain.models import FailureKind, TestCaseResult, TestOutcome

# Free-text patterns (suite-level errors, error messages); never used to detect assertions.
_KIND_PATTERNS: list[tuple[FailureKind, re.Pattern[str]]] = [
    ("syntax", re.compile(r"SyntaxError|Unexpected token|IndentationError|Transform failed")),
    (
        "import",
        re.compile(
            r"ModuleNotFoundError|ImportError|Cannot find module|ERR_MODULE_NOT_FOUND|does not provide an export named|is not exported|Failed to (load|resolve) (url|import)|is not a function|is not a constructor"
        ),
    ),
    ("fixture", re.compile(r"fixture '[^']+' not found")),
    ("timeout", re.compile(r"Timeout|timed out|TimeoutError")),
]
_SYNTAX_TYPES = {"SyntaxError", "IndentationError", "TabError"}
_IMPORT_TYPES = {"ModuleNotFoundError", "ImportError"}
# AssertionError (Python, node:assert, chai), pytest's Failed (pytest.fail, "DID NOT RAISE"), JUnit-style names.
_ASSERTION_TYPES = {"AssertionError", "AssertionFailedError", "JestAssertionError", "Failed"}
# Test-runner timeouts, matched at the start of the message only: pytest-timeout, Vitest, Jest, node:test.
_TIMEOUT_HEADER = re.compile(
    r'^(?:\w*Error: )?(?:Failed: |thrown: ")?(?:Timeout \(>|Test timed out in |Exceeded timeout of |test timed out after )'
)
_EXC_HEADER = re.compile(r"^(?P<exc>[A-Za-z_$][\w$.]*)(?: \[(?P<code>[A-Z_]+)\])?(?::|$)")
# pytest long tracebacks end with "<path>:<line>: <ExceptionType>" (where the exception was raised).
_PYTEST_LOCATION = re.compile(r"^(?P<path>\S.*?):\d+: (?P<exc>[A-Za-z_][\w.]*)$")
_PYTEST_E_LINE = re.compile(r"^E\s+(?P<exc>[A-Za-z_][\w.]*)(?::|$)")
_NODE_CAUSE = re.compile(r"^ {2}cause: (?P<exc>[A-Za-z_$][\w$]*)(?: \[(?P<code>[A-Z_]+)\])?:", re.MULTILINE)
_JS_FRAME = re.compile(r"^\s+at (?:[^\n]*? \()?(?:file://)?(?P<path>[^\s()]+?):\d+:\d+\)?\s*$", re.MULTILINE)
_VITEST_FRAME = re.compile(r"^\s*\u276f (?:\S+ )?(?P<path>[^\s:]+):\d+:\d+\s*$", re.MULTILINE)


@dataclass(frozen=True)
class FailureInfo:
    """What a test report says about one failure."""

    exc_type: str = ""
    header: str = ""
    # Repository path of the frame that raised the error, when the report shows it.
    origin: str | None = None
    # The report itself marks a failed expectation (pytest rewritten assert, Jest matcher result).
    expectation: bool = False


def failure_kind(text: str) -> FailureKind:
    """Kind of a failure known only as free text (e.g. a test suite that failed to run): never ``assertion``."""
    for kind, pattern in _KIND_PATTERNS:
        if pattern.search(text):
            return kind
    return "other"


def _repo_path(path: str) -> str:
    return posixpath.normpath(path.removeprefix("file://").removeprefix("/work/src/"))


def classify_failure(info: FailureInfo, test_file: str) -> FailureKind:
    header = info.header.strip()
    if info.exc_type == "TimeoutError" or _TIMEOUT_HEADER.match(header):
        return "timeout"
    if info.exc_type in _SYNTAX_TYPES:
        return "syntax"
    if info.exc_type in _IMPORT_TYPES:
        return "import"
    if info.expectation or info.exc_type in _ASSERTION_TYPES:
        # Only the test's own check counts: an AssertionError raised by the code under test (an `assert`
        # guard, a library) is a crash of that code. The message of a real assertion may quote anything.
        if info.origin is None or not test_file or _repo_path(info.origin) == _repo_path(test_file):
            return "assertion"
        return "other"
    kind = failure_kind(header)
    raised_by_product = info.origin is not None and bool(test_file) and _repo_path(info.origin) != _repo_path(test_file)
    if kind == "import" and info.exc_type == "TypeError" and raised_by_product:
        # "x is not a function" from the code under test is a crash of that code, not a bad import in the test.
        return "other"
    return kind if kind in ("syntax", "import", "fixture") else "other"


def _exception_name(first_line: str) -> tuple[str, bool]:
    """("KeyError", False) for "KeyError: 'name'"; node:assert's "[ERR_ASSERTION]" code counts as an assertion."""
    match = _EXC_HEADER.match(first_line)
    if match is None:
        return "", False
    return match["exc"].rsplit(".", 1)[-1], match["code"] == "ERR_ASSERTION"


def pytest_failure(message: str, body: str) -> FailureInfo:
    lines = [line.strip() for line in body.strip().splitlines() if line.strip()]
    exc, origin = "", None
    if lines and (location := _PYTEST_LOCATION.match(lines[-1])):
        exc, origin = location["exc"].rsplit(".", 1)[-1], location["path"]
    else:  # collection errors: no location line, the exception is on the last "E   " line
        for line in reversed(lines):
            if line_match := _PYTEST_E_LINE.match(line):
                exc = line_match["exc"].rsplit(".", 1)[-1]
                break
    first = message.strip().split("\n", 1)[0]
    if not exc:
        exc, _ = _exception_name(first)
    # Assertion rewriting reports the test's own failed `assert` as "assert <explanation>".
    return FailureInfo(exc_type=exc, header=message[:1000], origin=origin, expectation=first.startswith("assert "))


def node_test_failure(type_attr: str, message: str, body: str) -> FailureInfo:
    if type_attr == "testTimeoutFailure":
        return FailureInfo(exc_type="TimeoutError", header=message[:1000])
    # The cause and its stack come after the (code-controlled) message and the "failureType:" property.
    details = body.split("failureType:", 1)[-1]
    cause = _NODE_CAUSE.search(details)
    if cause is None:  # e.g. the whole file failed to load: the report has no details
        return FailureInfo(header=message[:1000])
    exc = "AssertionError" if cause["code"] == "ERR_ASSERTION" else cause["exc"]
    frame = _JS_FRAME.search(details, cause.end())
    return FailureInfo(exc_type=exc, header=message[:1000], origin=frame["path"] if frame else None)


def typed_failure(type_attr: str, message: str, body: str) -> FailureInfo:
    """JUnit writers that put the error class in ``type`` (Vitest, most xunit reporters)."""
    frame = _VITEST_FRAME.search(body) or _JS_FRAME.search(body)
    return FailureInfo(
        exc_type=type_attr.rsplit(".", 1)[-1], header=message[:1000], origin=frame["path"] if frame else None
    )


def junit_failure(node: Any) -> FailureInfo:
    type_attr = node.attrib.get("type", "") or ""
    message = node.attrib.get("message", "") or ""
    body = node.text or ""
    if "ERR_TEST_FAILURE" in body or type_attr.endswith("Failure"):
        return node_test_failure(type_attr, message, body)
    if type_attr:
        return typed_failure(type_attr, message, body)
    return pytest_failure(message, body)


def jest_failure(messages: list[str], details: list[Any]) -> FailureInfo:
    text = "\n".join(str(m) for m in messages).strip()
    first = text.split("\n", 1)[0]
    exc, node_assert = _exception_name(first)
    matcher = any(isinstance(d, dict) and isinstance(d.get("matcherResult"), dict) for d in details)
    expectation = (
        matcher
        or node_assert
        # Jest matcher errors, and node:assert errors as Jest formats them ("assert.strictEqual(received, ...").
        or first.startswith(("expect(", "Error: expect(", "assert(", "assert."))
    )
    frame = _JS_FRAME.search(text)
    header = "\n".join(text.splitlines()[:3])[:1000]
    return FailureInfo(
        exc_type="AssertionError" if node_assert else exc,
        header=header,
        origin=frame["path"] if frame else None,
        expectation=expectation,
    )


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
            kind = classify_failure(junit_failure(node), file)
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
                messages = [str(m) for m in a.get("failureMessages") or []]
                text = "\n".join(messages)
                cases.append(
                    TestCaseResult(
                        test_id=f"{file}::{a.get('fullName', '')}",
                        file=file,
                        outcome=TestOutcome.FAILED,
                        failure_kind=classify_failure(jest_failure(messages, a.get("failureDetails") or []), file),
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
            # Never imported by the tests: its changed lines count as not covered (conservative, never inflated).
            executable += len(lines)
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
            # Not instrumented (no test imported it): its changed lines count as not covered.
            executable += len(lines)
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
