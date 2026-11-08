"""Helpers shared by the static-analysis output parsers."""

from __future__ import annotations

import posixpath

from prreview.domain.fingerprint import compute_fingerprint, short_id
from prreview.domain.models import Evidence, EvidenceKind, Finding, FindingSource, Location, Severity
from prreview.domain.owasp import normalize_cwe, owasp_for_cwes
from prreview.guardrails.redact import redact_text

CONFIDENCE = {"HIGH": 0.9, "MEDIUM": 0.6, "LOW": 0.3}


def strip_workspace(path: str) -> str:
    """Repository-relative path for a path reported by a tool: "/work/src/a.py", "././a.py", "src/../a.py"."""
    if not path:
        return path
    return posixpath.normpath(path.removeprefix("/work/src/")).lstrip("/")


def make_static_finding(
    *,
    tool: str,
    rule_id: str,
    title: str,
    description: str,
    severity: Severity,
    confidence_label: str,
    cwes: list[str],
    path: str,
    start_line: int,
    end_line: int | None = None,
    snippet: str | None = None,
    remediation: str | None = None,
    source: FindingSource = FindingSource.SAST,
    extra_evidence: list[Evidence] | None = None,
) -> Finding:
    normalized = [c for c in (normalize_cwe(x) for x in cwes) if c]
    confidence = CONFIDENCE.get(confidence_label.upper(), 0.5)
    evidence_kind = EvidenceKind.SAST_HIGH_CONFIDENCE if confidence >= 0.9 else EvidenceKind.SAST
    evidence = [Evidence(kind=evidence_kind, detail=f"{tool} rule {rule_id}", ref=rule_id)]
    evidence.extend(extra_evidence or [])
    path = strip_workspace(path)
    finding = Finding(
        id=f"sast:{tool}:{short_id(tool, rule_id, path, start_line)}",
        source=source,
        tool=tool,
        rule_id=rule_id,
        title=title[:140],
        description=redact_text(description)[:1500],
        severity=severity,
        confidence=confidence,
        cwe=normalized,
        owasp=owasp_for_cwes(normalized),
        location=Location(path=path, start_line=max(1, start_line), end_line=end_line),
        snippet=redact_text(snippet)[:500] if snippet else None,
        remediation=remediation,
        evidence=evidence,
    )
    finding.fingerprint = compute_fingerprint(finding)
    return finding
