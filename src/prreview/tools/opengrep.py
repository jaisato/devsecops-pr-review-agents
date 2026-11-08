"""Opengrep (Semgrep-compatible) JSON output parser."""

from __future__ import annotations

import json

from prreview.domain.models import Finding, Severity
from prreview.tools.common import make_static_finding

_SEVERITY = {
    "CRITICAL": Severity.HIGH,
    "ERROR": Severity.HIGH,
    "HIGH": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "INFO": Severity.LOW,
    "LOW": Severity.LOW,
}


def parse_opengrep(output: str) -> list[Finding]:
    """Raises ValueError or TypeError on an empty or malformed report: it is never a clean scan."""
    data = json.loads(output)
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list):
        raise TypeError("opengrep report without a results list")
    findings: list[Finding] = []
    for item in results:
        extra = item.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        if meta.get("category") not in (None, "security"):
            continue
        cwes = meta.get("cwe") or []
        if isinstance(cwes, str):
            cwes = [cwes]
        rule_id = str(item.get("check_id", "opengrep"))
        for prefix in ("opt.prreview.rules.opengrep.", "opt.prreview.rules.custom."):
            rule_id = rule_id.removeprefix(prefix)
        short_rule = rule_id.rsplit(".", 1)[-1]
        findings.append(
            make_static_finding(
                tool="opengrep",
                rule_id=rule_id,
                title=f"{short_rule}: {extra.get('message', '').splitlines()[0] if extra.get('message') else ''}",
                description=extra.get("message", ""),
                severity=_SEVERITY.get(str(extra.get("severity", "INFO")).upper(), Severity.LOW),
                confidence_label=str(meta.get("confidence", "MEDIUM")),
                cwes=list(cwes),
                path=item.get("path", ""),
                start_line=int(item.get("start", {}).get("line", 1)),
                end_line=int(item.get("end", {}).get("line", 1)),
                snippet=extra.get("lines"),
                remediation=extra.get("fix") or (meta.get("references") or [None])[0],
            )
        )
    return findings
