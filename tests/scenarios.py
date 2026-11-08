"""Reusable review scenarios (fake GitHub + scripted LLM + fake sandbox)."""

from __future__ import annotations

import json
import re
from typing import Any

from prreview.domain.models import SandboxRun, TestCaseResult, TestOutcome
from prreview.github.fake import FakeGitHub
from prreview.llm.client import ScriptedLLM
from prreview.llm.schemas import (
    DiffTriage,
    FailureClassificationOutput,
    FailureVerdict,
    GeneratedTestFile,
    LLMFinding,
    ReviewSummary,
    SecurityReviewOutput,
    StaticVerdict,
    SymbolRisk,
)
from prreview.sandbox.fake import FakeSandbox
from prreview.sandbox.protocol import TestRunSpec, ToolOutput

BASE = {
    "app/__init__.py": "",
    "app/db.py": (
        "import sqlite3\n\n\n"
        "def get_user(conn, user_id):\n"
        "    cur = conn.cursor()\n"
        '    cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))\n'
        "    return cur.fetchone()\n"
    ),
    "tests/test_db.py": "def test_placeholder():\n    assert True\n",
}
HEAD = {
    **BASE,
    "app/db.py": (
        "import sqlite3\n\n\n"
        "def get_user(conn, user_id):\n"
        "    cur = conn.cursor()\n"
        '    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")\n'
        "    return cur.fetchone()\n"
    ),
}
BANDIT = {
    "results": [
        {
            "filename": "app/db.py",
            "test_id": "B608",
            "test_name": "hardcoded_sql_expressions",
            "issue_severity": "MEDIUM",
            "issue_confidence": "HIGH",
            "issue_cwe": {"id": 89},
            "issue_text": "Possible SQL injection vector through string-based query construction.",
            "line_number": 6,
            "line_range": [6],
            "code": '6     cur.execute(f"SELECT * FROM users WHERE id = {user_id}")',
        }
    ]
}
POC = (
    "import sqlite3\nfrom app.db import get_user\n\n\n"
    "def test_get_user_rejects_injection():\n"
    "    conn = sqlite3.connect(':memory:')\n"
    "    conn.execute('CREATE TABLE users (id INTEGER, name TEXT)')\n"
    "    conn.execute(\"INSERT INTO users VALUES (1, 'a'), (2, 'b')\")\n"
    "    assert get_user(conn, '0 OR 1=1') is None\n"
)


def security_responder(system: str, user: str, schema: type) -> SecurityReviewOutput:
    static_id = re.search(r"id=(sast:bandit:\w+)", user).group(1)  # type: ignore[union-attr]
    return SecurityReviewOutput(
        findings=[
            LLMFinding(
                path="app/db.py",
                line=6,
                title="SQL injection through f-string query",
                category="sql_injection",
                cwe="CWE-89",
                severity="critical",
                confidence=0.95,
                description="user_id is interpolated into the SQL statement.",
                exploit_scenario="Passing '0 OR 1=1' returns arbitrary rows.",
                remediation="Use a parameterised query.",
                suggested_fix='    cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))',
                confirms_static_ids=[static_id],
                testable=True,
            )
        ],
        static_verdicts=[StaticVerdict(static_id=static_id, verdict="true_positive", reason="tainted input")],
    )


def poc_runner(spec: TestRunSpec, _archive: bytes) -> SandboxRun:
    """The PoC fails on head (vulnerable) and passes on base; control tests always pass."""
    cases = []
    for path in spec.test_files:
        if "control" in path:
            cases.append(TestCaseResult(test_id=f"{path}::test_control", file=path, outcome=TestOutcome.PASSED))
            continue
        failed = spec.snapshot == "head"
        cases.append(
            TestCaseResult(
                test_id=f"{path}::test_get_user_rejects_injection",
                file=path,
                outcome=TestOutcome.FAILED if failed else TestOutcome.PASSED,
                failure_kind="assertion" if failed else None,
                message="AssertionError: assert (1, 'a') is None" if failed else "",
            )
        )
    head_failed = spec.snapshot == "head"
    return SandboxRun(snapshot=spec.snapshot, install_ok=True, exit_code=1 if head_failed else 0, cases=cases)


def sqli_llm() -> ScriptedLLM:
    return ScriptedLLM(
        {
            "diff_triage": [
                DiffTriage(
                    intent="Builds the query inline.",
                    security_relevant=True,
                    risky_symbols=[SymbolRisk(path="app/db.py", qualified_name="get_user", risk="high")],
                )
            ],
            "security_review": [security_responder],
            "test_generation": [GeneratedTestFile(test_code=POC, rationale="PoC", expects_failure_on_head=True)],
            "failure_classification": [
                lambda s, u, schema: FailureClassificationOutput(
                    verdicts=[
                        FailureVerdict(
                            test_id=re.search(r"## Test (\S+)", u).group(1),
                            verdict="product_bug",
                            confidence=0.9,
                            explanation="injection returns a row",
                        )
                    ]  # type: ignore[union-attr]
                )
            ],
            "summary": [
                ReviewSummary(summary="The PR introduces a SQL injection in get_user.", highlights=["Use parameters"])
            ],
        }
    )


def sqli_sandbox() -> FakeSandbox:
    return FakeSandbox(
        static_outputs={"bandit": ToolOutput(exit_code=1, stdout=json.dumps(BANDIT))}, test_runner=poc_runner
    )


def sqli_github(owner: str = "acme", name: str = "shop", repo_id: int = 42, number: int = 7) -> FakeGitHub:
    gh = FakeGitHub()
    gh.add_repo(owner, name, repo_id=repo_id, private=False)
    gh.add_pull_request(owner, name, base_files=BASE, head_files=HEAD, number=number, title="Speed up user lookup")
    gh.repos[f"{owner}/{name}"].permissions["maintainer"] = "maintain"
    return gh


def scenario_github(
    *,
    base: dict[str, str] | None = None,
    head: dict[str, str] | None = None,
    title: str = "Speed up user lookup",
    body: str = "",
    config: str | None = None,
) -> FakeGitHub:
    """Like ``sqli_github`` with custom files, PR text and ``.github/devsecops-review.yml`` (base and head)."""
    gh = FakeGitHub()
    gh.add_repo("acme", "shop", repo_id=42, private=False)
    extra = {".github/devsecops-review.yml": config} if config is not None else {}
    gh.add_pull_request(
        "acme",
        "shop",
        base_files={**(BASE if base is None else base), **extra},
        head_files={**(HEAD if head is None else head), **extra},
        number=7,
        title=title,
        body=body,
    )
    gh.repos["acme/shop"].permissions["maintainer"] = "maintain"
    return gh


def quiet_llm(**overrides: Any) -> ScriptedLLM:
    """An LLM that answers every task, any number of times, without reporting anything."""
    responses: dict[str, Any] = {
        "diff_triage": lambda s, u, schema: DiffTriage(intent="Adds code.", security_relevant=True),
        "security_review": lambda s, u, schema: SecurityReviewOutput(),
        "test_generation": lambda s, u, schema: GeneratedTestFile(
            test_code="def test_ok():\n    assert True\n", rationale="smoke", expects_failure_on_head=False
        ),
        "failure_classification": lambda s, u, schema: FailureClassificationOutput(),
        "summary": lambda s, u, schema: ReviewSummary(summary="Nothing to report."),
    }
    responses.update(overrides)
    return ScriptedLLM(responses)
