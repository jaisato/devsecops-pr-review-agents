from __future__ import annotations

import json

import httpx
import pytest

from prreview.domain.models import EvidenceKind, FindingSource, Severity
from prreview.domain.owasp import normalize_cwe, owasp_for_cwes
from prreview.sandbox.protocol import ToolOutput
from prreview.tools import parse_tool_outputs
from prreview.tools.bandit import parse_bandit
from prreview.tools.common import strip_workspace
from prreview.tools.gitleaks import parse_gitleaks
from prreview.tools.opengrep import parse_opengrep
from prreview.tools.osv import OSVClient, dependency_changes, parse_dependencies
from prreview.tools.trojan_source import scan_trojan_source


def test_owasp_mapping():
    assert normalize_cwe("CWE-89: Improper Neutralization") == "CWE-89"
    assert normalize_cwe(78) == "CWE-78"
    assert normalize_cwe("nope") is None
    assert owasp_for_cwes(["CWE-89"]) == ["A05:2025"]
    assert owasp_for_cwes(["CWE-918"]) == ["A01:2025"]
    assert owasp_for_cwes(["CWE-1427"]) == ["A05:2025", "LLM01:2025"]


def test_bandit_parser_maps_confidence_to_evidence():
    out = json.dumps(
        {
            "results": [
                {
                    "filename": "./app/db.py",
                    "test_id": "B608",
                    "test_name": "sql",
                    "issue_severity": "MEDIUM",
                    "issue_confidence": "HIGH",
                    "issue_cwe": {"id": 89},
                    "issue_text": "SQL",
                    "line_number": 6,
                    "line_range": [6, 7],
                }
            ]
        }
    )
    (finding,) = parse_bandit(out)
    assert finding.location.path == "app/db.py" and finding.location.end_line == 7
    assert finding.severity is Severity.MEDIUM and finding.cwe == ["CWE-89"]
    assert finding.evidence[0].kind is EvidenceKind.SAST_HIGH_CONFIDENCE


def test_opengrep_parser_keeps_security_rules_only():
    out = json.dumps(
        {
            "results": [
                {
                    "check_id": "python.lang.security.audit.dangerous-system-call",
                    "path": "a.py",
                    "start": {"line": 3},
                    "end": {"line": 3},
                    "extra": {
                        "message": "Found system call",
                        "severity": "ERROR",
                        "metadata": {
                            "category": "security",
                            "cwe": ["CWE-78: OS Command Injection"],
                            "confidence": "LOW",
                        },
                    },
                },
                {
                    "check_id": "python.lang.best-practice.x",
                    "path": "a.py",
                    "start": {"line": 4},
                    "end": {"line": 4},
                    "extra": {"message": "style", "severity": "INFO", "metadata": {"category": "best-practice"}},
                },
            ]
        }
    )
    (finding,) = parse_opengrep(out)
    assert finding.severity is Severity.HIGH and finding.confidence == 0.3
    assert finding.evidence[0].kind is EvidenceKind.SAST


def test_gitleaks_parser_verified_vs_placeholder_vs_fixture():
    items = [
        {
            "RuleID": "github-pat",
            "File": "app/settings.py",
            "StartLine": 3,
            "Entropy": 4.5,
            "Match": "TOKEN=[REDACTED]",
            "Secret": "[REDACTED len=40]",
            "Placeholder": False,
            "Verified": True,
        },
        {
            "RuleID": "aws-access-token",
            "File": "app/x.py",
            "StartLine": 1,
            "Entropy": 3.6,
            "Secret": "[REDACTED]",
            "Placeholder": True,
            "Verified": False,
        },
        {
            "RuleID": "github-pat",
            "File": "tests/fixtures/conf.py",
            "StartLine": 1,
            "Entropy": 4.5,
            "Secret": "[REDACTED]",
            "Placeholder": False,
            "Verified": True,
        },
        {
            "RuleID": "generic-api-key",
            "File": "app/y.py",
            "StartLine": 2,
            "Entropy": 4.1,
            "Secret": "[REDACTED]",
            "Placeholder": False,
            "Verified": True,
        },
    ]
    verified, placeholder, fixture, generic = parse_gitleaks(json.dumps(items))
    assert verified.severity is Severity.CRITICAL and verified.source is FindingSource.SECRETS
    assert any(e.kind is EvidenceKind.SECRET_VERIFIED for e in verified.evidence)
    assert placeholder.severity is Severity.INFO
    assert fixture.severity is Severity.LOW and fixture.needs_verification
    assert generic.severity is Severity.HIGH and generic.needs_verification


def test_parse_tool_outputs_degrades_gracefully():
    findings, errors = parse_tool_outputs(
        {"bandit": ToolOutput(stdout="{not json"), "opengrep": ToolOutput(error="timeout"), "unknown": ToolOutput()}
    )
    assert findings == [] and len(errors) == 2


@pytest.mark.parametrize(
    ("output", "error"),
    [
        # Killed by the job timeout: no status, empty report (c47d479 returned this as a clean scan).
        (ToolOutput(exit_code=None, stdout=""), "bandit: did not complete (exit status None)"),
        # Usage error (e.g. a repository file named "--x.py"): exit 2 and nothing on stdout.
        (ToolOutput(exit_code=2, stdout=""), "bandit: did not complete (exit status 2)"),
        # Report dropped by the size limit while the status file exists.
        (ToolOutput(exit_code=1, stdout=""), "bandit: empty report"),
        (ToolOutput(exit_code=1, stdout="  \n"), "bandit: empty report"),
        (ToolOutput(exit_code=1, stdout='{"errors": []}'), "bandit: unparseable output (TypeError)"),
        (ToolOutput(error="timed out"), "bandit: timed out"),
    ],
)
def test_parse_tool_outputs_fails_closed(output, error):
    assert parse_tool_outputs({"bandit": output}) == ([], [error])


def test_parse_tool_outputs_checks_each_tools_success_codes_and_keeps_warnings():
    report = json.dumps({"results": []})
    findings, errors = parse_tool_outputs(
        {
            "bandit": ToolOutput(exit_code=1, stdout=report, warnings=["40 of 90 results on changed lines omitted"]),
            "opengrep": ToolOutput(exit_code=1, stdout=report),
            "gitleaks": ToolOutput(exit_code=1, stdout="[]"),
        }
    )
    assert findings == []
    assert errors == [
        "bandit: 40 of 90 results on changed lines omitted",
        "gitleaks: did not complete (exit status 1)",
    ]
    skipped = ToolOutput(skipped="no Python files to scan")
    assert parse_tool_outputs({"bandit": skipped, "opengrep": skipped}) == ([], [])


@pytest.mark.parametrize("parser", [parse_bandit, parse_opengrep, parse_gitleaks])
@pytest.mark.parametrize("output", ["", "  ", "null", "{}", "[]", '{"results": {}}'])
def test_parsers_reject_empty_or_malformed_reports(parser, output):
    if parser is parse_gitleaks and output == "[]":
        assert parser(output) == []
        return
    with pytest.raises((ValueError, TypeError)):
        parser(output)


def test_tool_paths_are_normalised():
    assert [strip_workspace(p) for p in ("././-x.py", "./app/db.py", "/work/src/app/db.py", "src/../a.py")] == [
        "-x.py",
        "app/db.py",
        "app/db.py",
        "a.py",
    ]


def test_trojan_source_detection_only_on_changed_lines():
    content = "ok = 1\naccess = 'user\u202e // admin'\nif is_\u0430dmin:\n    pass\n"
    findings = scan_trojan_source("a.py", content, {2, 3})
    rules = {f.rule_id for f in findings}
    assert rules == {"trojan-source.bidi", "trojan-source.homoglyph"}
    assert scan_trojan_source("a.py", "\ufeffimport os\n", {1}) == []


@pytest.mark.parametrize(
    "lock",
    [
        '"legacy-utils@npm:lodash@4.17.20":\n  version "4.17.20"\n  resolved "x"\n',
        '"legacy-utils@npm:lodash@4.17.20":\n  version: 4.17.20\n  resolution: "lodash@npm:4.17.20"\n',
    ],
)
def test_yarn_aliases_are_checked_under_the_real_package_name(lock: str) -> None:
    assert {(d.name, d.version) for d in parse_dependencies("yarn.lock", lock)} == {("lodash", "4.17.20")}


@pytest.mark.parametrize(
    ("selector", "name"),
    [
        ("lodash@^4.17.0", "lodash"),
        ("lodash@npm:^4.17.0", "lodash"),
        ("@scope/pkg@npm:1.0.0", "@scope/pkg"),
        ("legacy@npm:@scope/pkg@1.0.0", "@scope/pkg"),
        ("@scope/alias@npm:lodash@^4.0.0", "lodash"),
        ("lodash@patch:lodash@npm%3A4.17.20#./fix.patch", "lodash"),
    ],
)
def test_yarn_selectors_give_the_package_osv_knows(selector: str, name: str) -> None:
    lock = f'"{selector}":\n  version "1.2.3"\n'
    assert {d.name for d in parse_dependencies("yarn.lock", lock)} == {name}


def test_dependency_diff_for_lockfiles():
    base = json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/lodash": {"version": "4.17.21"}}})
    head = json.dumps(
        {
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/lodash": {"version": "4.17.20"},
                "node_modules/@scope/pkg": {"version": "1.0.0"},
            },
        }
    )
    changes = dependency_changes("package-lock.json", base, head)
    assert {(d.name, d.version) for d in changes} == {("lodash", "4.17.20"), ("@scope/pkg", "1.0.0")}
    reqs = parse_dependencies("requirements.txt", "Django==3.2.0  # pinned\nrequests>=2\nPyYAML[extra]==5.3\n")
    assert {(d.name, d.version) for d in reqs} == {("django", "3.2.0"), ("pyyaml", "5.3")}
    yarn = '"lodash@^4.17.0":\n  version "4.17.20"\n  resolved "x"\n'
    assert {(d.name, d.version) for d in parse_dependencies("yarn.lock", yarn)} == {("lodash", "4.17.20")}
    uv = '[[package]]\nname = "Jinja2"\nversion = "2.10"\n'
    assert {(d.name, d.version) for d in parse_dependencies("uv.lock", uv)} == {("jinja2", "2.10")}


@pytest.mark.asyncio
async def test_osv_client_builds_findings():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/querybatch"):
            return httpx.Response(200, json={"results": [{"vulns": [{"id": "GHSA-xxxx"}]}]})
        return httpx.Response(
            200,
            json={
                "id": "GHSA-xxxx",
                "summary": "Prototype pollution",
                "aliases": ["CVE-2020-8203"],
                "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-1321"]},
            },
        )

    client = OSVClient(transport=httpx.MockTransport(handler))
    changes = dependency_changes("requirements.txt", "", "lodashpy==1.0\n")
    findings = await client.scan({"requirements.txt": changes}, {"requirements.txt": "lodashpy==1.0\n"})
    (finding,) = findings
    assert finding.source is FindingSource.SCA and finding.severity is Severity.HIGH
    assert "A03:2025" in finding.owasp and finding.evidence[0].kind is EvidenceKind.KNOWN_VULNERABLE_DEPENDENCY
