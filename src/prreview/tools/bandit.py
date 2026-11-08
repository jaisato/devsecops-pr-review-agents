"""Bandit (Python SAST) JSON report parser."""

from __future__ import annotations

import json

from prreview.domain.models import Finding, Severity
from prreview.tools.common import make_static_finding

_SEVERITY = {"HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}


def parse_bandit(output: str) -> list[Finding]:
    if not output.strip():
        return []
    data = json.loads(output)
    findings: list[Finding] = []
    for item in data.get("results", []):
        cwe = item.get("issue_cwe") or {}
        cwes = [f"CWE-{cwe['id']}"] if cwe.get("id") else []
        line_range = item.get("line_range") or [item.get("line_number", 1)]
        findings.append(
            make_static_finding(
                tool="bandit",
                rule_id=item.get("test_id", "B000"),
                title=f"{item.get('test_name', 'bandit')}: {item.get('issue_text', '')}",
                description=item.get("issue_text", ""),
                severity=_SEVERITY.get(item.get("issue_severity", "LOW"), Severity.LOW),
                confidence_label=item.get("issue_confidence", "LOW"),
                cwes=cwes,
                path=item.get("filename", ""),
                start_line=int(item.get("line_number", 1)),
                end_line=int(max(line_range)) if line_range else None,
                snippet=item.get("code"),
                remediation=item.get("more_info"),
            )
        )
    return findings
