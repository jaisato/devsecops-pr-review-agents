"""Stable fingerprints used for de-duplication and for the per-repo suppression memory."""

from __future__ import annotations

import hashlib
import re

from prreview.domain.models import Finding

_WS = re.compile(r"\s+")


def _normalize_snippet(snippet: str | None) -> str:
    if not snippet:
        return ""
    return _WS.sub(" ", snippet).strip().lower()[:400]


def finding_key(finding: Finding) -> str:
    """Category key: the primary CWE when known, otherwise the rule or the title."""
    if finding.cwe:
        return finding.cwe[0]
    if finding.rule_id:
        return finding.rule_id
    return _WS.sub(" ", finding.title.lower()).strip()


def _anchor(finding: Finding) -> str:
    snippet = _normalize_snippet(finding.snippet)
    if not snippet:
        return str(finding.location.start_line)
    if "[redacted" in snippet:
        # Different secrets redact to the same text, so the text cannot tell them apart.
        return f"{snippet}|{finding.rule_id or ''}|{finding.location.start_line}"
    return snippet


def compute_fingerprint(finding: Finding, *, identity: str | None = None) -> str:
    """Line-independent when a snippet identifies the finding, so it survives unrelated edits.

    A redacted snippet does not identify it: a dismissed secret that moves is reported again, which is
    the safe direction, while dismissing one secret never hides another. ``identity`` names what the finding
    is about when it has neither a snippet nor a real line, such as the function a generated test targets.
    """
    raw = f"{finding.location.path}|{finding_key(finding)}|{identity or _anchor(finding)}"
    return hashlib.sha256(raw.encode()).hexdigest()[:20]


def short_id(*parts: object) -> str:
    raw = "|".join(str(p) for p in parts)
    return hashlib.sha256(raw.encode()).hexdigest()[:12]
