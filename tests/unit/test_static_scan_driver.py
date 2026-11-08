"""Pure parts of the tools-image scanner driver (sandbox_images/tools/static_scan.py)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import ModuleType

import pytest

from prreview.tools.bandit import parse_bandit
from prreview.tools.gitleaks import parse_gitleaks
from prreview.tools.opengrep import parse_opengrep

ROOT = Path(__file__).resolve().parents[2]
MAX_REPORT_BYTES = 5 * 1024 * 1024
BUDGET = int(MAX_REPORT_BYTES * 0.8)


def _load_driver() -> ModuleType:
    spec = importlib.util.spec_from_file_location("sandbox_static_scan", ROOT / "sandbox_images/tools/static_scan.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


driver = _load_driver()


def _bandit_result(path: str, line: int, test_id: str = "B101", severity: str = "LOW") -> dict:
    return {
        "code": f"{line} assert value == {line}  # padding to make every result realistic in size\n",
        "col_offset": 4,
        "end_col_offset": 40,
        "filename": path,
        "issue_confidence": "HIGH",
        "issue_cwe": {
            "id": 703 if test_id == "B101" else 89,
            "link": "https://cwe.mitre.org/data/definitions/703.html",
        },
        "issue_severity": severity,
        "issue_text": "Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.",
        "line_number": line,
        "line_range": [line],
        "more_info": f"https://bandit.readthedocs.io/en/1.9.4/plugins/{test_id.lower()}_assert_used.html",
        "test_id": test_id,
        "test_name": "assert_used" if test_id == "B101" else "hardcoded_sql_expressions",
    }


def test_thousands_of_generated_results_cannot_push_a_real_finding_out_of_the_report():
    """The reviewer's attack: 9,000 asserts make the raw Bandit report exceed the 5 MiB report limit."""
    noise = [_bandit_result("././tests/test_big.py", line) for line in range(1, 9001)]
    real = _bandit_result("././app/db.py", 6, test_id="B608", severity="MEDIUM")
    raw = {"results": [*noise, real], "errors": [], "metrics": {"_totals": {}}}
    assert len(json.dumps(raw)) > MAX_REPORT_BYTES
    added = {"tests/test_big.py": [(1, 9000)], "app/db.py": [(6, 6)]}

    report, warnings, counts = driver.trim_bandit(raw, added, BUDGET)

    encoded = json.dumps(report)
    assert len(encoded) < BUDGET
    findings = parse_bandit(encoded)
    assert [(f.rule_id, f.location.path, f.location.start_line) for f in findings if f.rule_id == "B608"] == [
        ("B608", "app/db.py", 6)
    ]
    assert sum(f.rule_id == "B101" for f in findings) == driver.MAX_PER_GROUP
    assert counts == {"results": 9001, "on_added_lines": 9001, "kept": driver.MAX_PER_GROUP + 1}
    assert warnings and "8950 of 9001 results on changed lines omitted" in warnings[0]


def test_bandit_paths_are_normalised_and_results_limited_to_added_lines():
    raw = {
        "results": [
            _bandit_result("././-x.py", 2, test_id="B602", severity="HIGH"),
            _bandit_result("./app/db.py", 10, test_id="B608", severity="MEDIUM"),
            _bandit_result("./app/db.py", 3, test_id="B608", severity="MEDIUM"),
        ],
        "errors": [{"filename": "././bad.py", "reason": "syntax error while parsing AST from file"}],
    }
    report, warnings, _ = driver.trim_bandit(raw, {"-x.py": [(1, 2)], "app/db.py": [(3, 3)]}, BUDGET)
    assert [(r["filename"], r["line_number"]) for r in report["results"]] == [("-x.py", 2), ("app/db.py", 3)]
    assert set(report["results"][0]) == {
        "filename",
        "test_id",
        "test_name",
        "issue_severity",
        "issue_confidence",
        "issue_cwe",
        "issue_text",
        "line_number",
        "line_range",
        "code",
        "more_info",
    }
    assert warnings == ["1 file(s) could not be analysed: bad.py (syntax error while parsing AST from file)"]
    # Without line information every result is kept (fail closed).
    report, _, _ = driver.trim_bandit(raw, None, BUDGET)
    assert len(report["results"]) == 3


def test_opengrep_trim_keeps_parser_fields_and_reports_files_not_fully_analysed():
    raw = {
        "results": [
            {
                "check_id": "opt.prreview.rules.opengrep.javascript.lang.security.detect-child-process",
                "path": "web/run.js",
                "start": {"line": 2, "col": 1},
                "end": {"line": 2, "col": 40},
                "extra": {
                    "message": "Detected calls to child_process from a function argument",
                    "severity": "ERROR",
                    "metadata": {
                        "category": "security",
                        "cwe": "CWE-78: OS Command Injection",
                        "confidence": "LOW",
                        "references": ["https://owasp.org/Top10/A03_2021-Injection"],
                        "owasp": ["A03:2021"],
                    },
                    "lines": 'exports.run = (req) => cp.exec("ls " + req.query.dir);',
                    "metavars": {"$X": {"abstract_content": "x" * 5000}},
                },
            },
            {
                "check_id": "python.lang.best-practice.x",
                "path": "a.py",
                "start": {"line": 1},
                "end": {"line": 1},
                "extra": {"message": "style", "severity": "INFO", "metadata": {"category": "best-practice"}},
            },
        ],
        "errors": [
            {"code": 3, "level": "warn", "type": ["PartialParsing", [{"path": "web/run.js"}]], "path": "web/run.js"},
            {"code": 3, "level": "warn", "type": "Timeout", "path": "./slow.js"},
        ],
        "paths": {"scanned": ["web/run.js", "a.py"]},
    }
    report, warnings, counts = driver.trim_opengrep(raw, None, BUDGET)
    assert counts == {"results": 2, "on_added_lines": 1, "kept": 1}
    assert "metavars" not in json.dumps(report)
    (finding,) = parse_opengrep(json.dumps(report))
    assert finding.rule_id == "javascript.lang.security.detect-child-process"
    assert finding.cwe == ["CWE-78"] and finding.severity.value == "high"
    assert finding.remediation == "https://owasp.org/Top10/A03_2021-Injection"
    assert warnings == ["2 file(s) not fully analysed: web/run.js (PartialParsing); slow.js (Timeout)"]


def test_gitleaks_values_never_leave_the_sandbox_and_real_secrets_rank_first():
    secret = "ghp_" + "9fK2aB7cD1eF3gH5iJ7kL9mN1oP3qR5sT7uV"
    root = "/work/.prreview-scan-x/gitleaks/r/"
    items = [
        {
            "RuleID": "github-pat",
            "File": f"{root}.env",
            "StartLine": 1,
            "EndLine": 1,
            "Entropy": 4.9,
            "Match": f"GITHUB_TOKEN={secret}",
            "Secret": secret,
        },
        {"RuleID": "generic-api-key", "File": f"{root}config.yml", "StartLine": 9, "Secret": "changeme-please"},
        {"RuleID": "generic-api-key", "File": f"{root}config.yml", "StartLine": 2, "Secret": "example-key-123"},
    ]
    report, warnings, counts = driver.redact_gitleaks(items, root, {"config.yml": [(1, 3)]}, BUDGET)
    encoded = json.dumps(report)
    assert secret not in encoded and "changeme" not in encoded
    assert [(r["File"], r["StartLine"], r["Placeholder"]) for r in report] == [
        (".env", 1, False),
        ("config.yml", 2, True),
    ]
    assert report[0]["Match"] == "GITHUB_TOKEN=[REDACTED]" and report[0]["Secret"] == "[REDACTED len=40]"
    assert counts == {"results": 3, "on_added_lines": 2, "kept": 2} and warnings == []
    assert {f.location.path for f in parse_gitleaks(encoded)} == {".env", "config.yml"}


def test_cap_results_respects_the_byte_budget():
    items = [{"rule": "r", "file": f"f{i}", "pad": "x" * 100} for i in range(100)]
    kept, omitted = driver.cap_results(
        items, group=lambda r: (r["rule"], r["file"]), priority=lambda r: r["file"], budget_bytes=1200
    )
    assert 0 < len(kept) < 100 and omitted == 100 - len(kept)
    assert sum(len(json.dumps(r)) + 2 for r in kept) <= 1200


@pytest.mark.parametrize(
    ("tool", "code", "problem", "content", "error"),
    [
        ("opengrep", None, "timed out after 120s", None, "timed out after 120s"),
        ("bandit", 2, "", b"", "exited with status 2"),  # usage error, e.g. a file named "--x.py"
        ("bandit", None, "", None, "exited with status None"),
        ("opengrep", -9, "", None, "killed by signal 9"),
        ("gitleaks", 1, "", b"[]", "exited with status 1"),
        ("bandit", 1, "", None, "produced no report"),
        ("opengrep", 0, "", b"", "produced an empty report"),  # OOM-killed worker: exit 0, no output
        ("bandit", 0, "", b"{not json", "produced an unreadable report"),
        ("bandit", 0, "", b'{"unexpected": true}', "produced an unreadable report"),
        ("gitleaks", 0, "", b"{}", "produced an unreadable report"),
    ],
)
def test_evaluate_fails_closed(tool, code, problem, content, error):
    trim = {
        "bandit": lambda data: driver.trim_bandit(data, None, BUDGET),
        "opengrep": lambda data: driver.trim_opengrep(data, None, BUDGET),
        "gitleaks": lambda data: driver.redact_gitleaks(data, "", None, BUDGET),
    }[tool]
    status, report = driver.evaluate(tool, code, problem, content, trim)
    assert status["state"] == "failed" and error in status["error"] and report is None


def test_evaluate_publishes_completed_scans():
    content = json.dumps({"results": [_bandit_result("./a.py", 1)], "errors": []}).encode()
    status, report = driver.evaluate("bandit", 1, "", content, lambda data: driver.trim_bandit(data, None, BUDGET))
    assert status["state"] == "ok" and status["exit_code"] == 1 and report is not None
    assert [f.location.path for f in parse_bandit(report.decode())] == ["a.py"]


def test_select_files_keeps_odd_names_and_rejects_escapes_and_non_files():
    paths = ["README.md", "./README.md", "../etc/passwd", "/etc/passwd", "src", "missing.py", "Makefile"]
    selected, missing = driver.select_files(paths, ROOT)
    assert selected == ["README.md", "Makefile"]
    assert missing == ["../etc/passwd", "/etc/passwd", "src", "missing.py"]


def test_added_line_helpers_and_time_budget():
    added = driver.parse_added({"./a.py": [[5, 7]], "b.py": []})
    assert added == {"a.py": [(5, 7)], "b.py": []}
    assert driver.on_added_lines("a.py", 7, 9, added) and not driver.on_added_lines("a.py", 8, 9, added)
    assert not driver.on_added_lines("b.py", 1, 1, added) and driver.on_added_lines("c.py", 1, 1, added)
    assert driver.on_added_lines("a.py", 1, 1, None)
    assert driver.repo_path("/work/src/./x/../a.py") == "a.py" and driver.repo_path(None) == ""
    deadline = driver.time.monotonic() + 100
    assert 24 < driver.tool_budget(deadline, "gitleaks", ["gitleaks", "bandit", "opengrep"]) <= 25
    assert 49 < driver.tool_budget(deadline, "opengrep", ["bandit", "opengrep"]) < 67
