"""Failure classification of real test reports produced by the sandbox images.

The samples in tests/fixtures/sandbox_reports were generated with the sandbox images (pytest 9.2,
node 22 node:test, Vitest 3.2.4, Jest 30.2) from tests whose product code crashes, raises its own
AssertionError, or whose own expectation fails. Only the last kind proves anything about the code
under test, so only that kind may be an "assertion" (evidence_gate requires it for PoC evidence).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from prreview.sandbox.runner.reports import (
    FailureInfo,
    classify_failure,
    failure_kind,
    parse_jest,
    parse_junit,
)

REPORTS = Path(__file__).resolve().parents[1] / "fixtures" / "sandbox_reports"


def _kinds(cases) -> dict[str, tuple[str, str | None]]:
    return {c.test_id.split("::")[-1]: (c.outcome.value, c.failure_kind) for c in cases}


def test_pytest_only_counts_the_tests_own_failed_checks_as_assertions():
    cases = parse_junit((REPORTS / "pytest-junit.xml").read_bytes(), ["tests/test_cases.py"])
    assert _kinds(cases) == {
        "test_rewritten_assert": ("failed", "assertion"),
        "test_assert_with_message": ("failed", "assertion"),
        # The reviewer's reproduction: product code raises KeyError while the assert is evaluated.
        "test_product_keyerror_inside_assert": ("failed", "other"),
        # An `assert` guard inside product code is a crash of the code under test, not the PoC's check.
        "test_product_assertion": ("failed", "other"),
        "test_did_not_raise": ("failed", "assertion"),
        "test_pytest_fail": ("failed", "assertion"),
        "test_explicit_raise_assertion_error": ("failed", "assertion"),
        "test_fixture_error": ("error", "other"),
        "test_missing_fixture": ("error", "fixture"),
        "test_timeout": ("failed", "timeout"),
    }
    keyerror = next(c for c in cases if c.test_id.endswith("test_product_keyerror_inside_assert"))
    assert keyerror.message == "KeyError: 'name'" and "assert get_user" in keyerror.traceback


def test_pytest_collection_errors():
    cases = parse_junit(
        (REPORTS / "pytest-junit-collection-errors.xml").read_bytes(),
        ["tests/test_collect_error.py", "tests/test_syntax_error.py"],
    )
    assert sorted((c.file, c.outcome.value, c.failure_kind) for c in cases) == [
        ("tests/test_collect_error.py", "error", "import"),
        ("tests/test_syntax_error.py", "error", "syntax"),
    ]


@pytest.mark.parametrize(
    ("sample", "test_file", "kind"),
    [
        ("assert-equal", "a", "assertion"),
        ("assert-ok", "h", "assertion"),
        ("throws-missing", "d", "assertion"),
        ("product-typeerror", "b", "other"),
        ("product-assertion", "c", "other"),
        ("timeout", "e", "timeout"),
        ("import-error", "f", "other"),
    ],
)
def test_node_test_runner(sample, test_file, kind):
    xml = (REPORTS / f"node-test-{sample}.xml").read_bytes()
    (case,) = parse_junit(xml, [f"lib/__ai_tests__/{test_file}.ai.test.js"])
    assert case.failure_kind == kind


def test_node_test_assertion_must_be_raised_in_the_test_file():
    xml = (REPORTS / "node-test-assert-equal.xml").read_bytes()
    (case,) = parse_junit(xml, ["lib/__ai_tests__/a.ai.test.js"])
    assert case.failure_kind == "assertion"
    (case,) = parse_junit(xml.replace(b"__ai_tests__/a.ai.test.js:4", b"helpers/check.js:4"), ["x.js"])
    assert case.failure_kind == "other"


def test_vitest():
    test_file = "src/__ai_tests__/user.ai.test.ts"
    assert _kinds(parse_junit((REPORTS / "vitest-junit.xml").read_bytes(), [test_file])) == {
        "cases > expect toBe": ("failed", "assertion"),
        "cases > product typeerror inside expect": ("failed", "other"),
        "cases > product assertion": ("failed", "other"),
        "cases > toThrow missing": ("failed", "assertion"),
        "cases > node assert in test": ("failed", "assertion"),
        "cases > timeout": ("failed", "timeout"),
        "cases > expect toEqual": ("failed", "assertion"),
    }
    load_errors = parse_junit(
        (REPORTS / "vitest-junit-load-errors.xml").read_bytes(),
        ["src/__ai_tests__/imp.ai.test.ts", "src/__ai_tests__/syn.ai.test.ts"],
    )
    assert sorted((c.file, c.failure_kind) for c in load_errors) == [
        ("src/__ai_tests__/imp.ai.test.ts", "import"),
        ("src/__ai_tests__/syn.ai.test.ts", "syntax"),
    ]


def test_jest():
    cases = parse_jest(
        (REPORTS / "jest.json").read_bytes(), ["lib/__ai_tests__/user.ai.test.js", "lib/__ai_tests__/imp.ai.test.js"]
    )
    assert _kinds(cases) == {
        "<suite>": ("error", "import"),
        "cases expect toBe": ("failed", "assertion"),
        "cases product typeerror inside expect": ("failed", "other"),
        "cases product assertion": ("failed", "other"),
        "cases toThrow missing": ("failed", "assertion"),
        "cases node assert in test": ("failed", "assertion"),
        "cases timeout": ("failed", "timeout"),
        "cases expect toEqual": ("failed", "assertion"),
    }


def test_traceback_text_alone_never_makes_an_assertion():
    """The old classifier matched "assert " / "expect(" anywhere, i.e. in the quoted test source."""
    xml = b"""<testsuite><testcase classname="tests.test_poc" name="test_poc">
      <failure message="TypeError: 'NoneType' object is not subscriptable">def test_poc():
&gt;       assert get_user(None, "0 OR 1=1") is None
        expect(rows).toEqual([])

app/db.py:2: TypeError</failure></testcase></testsuite>"""
    (case,) = parse_junit(xml, ["tests/test_poc.py"])
    assert case.failure_kind == "other"
    assert failure_kind("AssertionError: expect(received).toBe(expected)") == "other"
    assert failure_kind("Test suite failed to run\n\nCannot find module '../x'") == "import"


@pytest.mark.parametrize(
    ("info", "kind"),
    [
        (FailureInfo(exc_type="AssertionError", origin="/work/src/tests/t.py"), "assertion"),
        (FailureInfo(exc_type="AssertionError", origin="file:///work/src/tests/t.py"), "assertion"),
        (FailureInfo(exc_type="AssertionError"), "assertion"),
        (FailureInfo(exc_type="AssertionError", origin="app/models.py"), "other"),
        (FailureInfo(expectation=True, header="assert 'Cannot find module x' == ''"), "assertion"),
        (FailureInfo(exc_type="Failed", header="Failed: Timeout (>60.0s) from pytest-timeout."), "timeout"),
        (FailureInfo(exc_type="TimeoutError"), "timeout"),
        (FailureInfo(exc_type="ModuleNotFoundError"), "import"),
        (FailureInfo(exc_type="IndentationError"), "syntax"),
        (FailureInfo(exc_type="TypeError", header="x.map is not a function"), "import"),
        (FailureInfo(exc_type="KeyError", header="KeyError: 'name'"), "other"),
    ],
)
def test_classify_failure(info, kind):
    assert classify_failure(info, "tests/t.py") == kind


@pytest.mark.parametrize("header", ["TypeError: callback is not a function", "TypeError: Widget is not a constructor"])
def test_a_type_error_raised_by_the_product_is_not_an_import_error(header: str) -> None:
    info = FailureInfo(exc_type="TypeError", header=header, origin="src/widget.ts")
    assert classify_failure(info, "tests/widget.test.ts") == "other"


@pytest.mark.parametrize("origin", ["tests/widget.test.ts", None])
def test_a_type_error_in_the_generated_test_is_still_an_import_error(origin: str | None) -> None:
    info = FailureInfo(exc_type="TypeError", header="TypeError: render is not a function", origin=origin)
    assert classify_failure(info, "tests/widget.test.ts") == "import"
