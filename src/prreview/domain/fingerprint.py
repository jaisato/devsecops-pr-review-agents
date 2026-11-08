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


def compute_fingerprint(finding: Finding) -> str:
    """Line-independent when a snippet is available, so it survives unrelated edits."""
    anchor = _normalize_snippet(finding.snippet) or str(finding.location.start_line)
    raw = f"{finding.location.path}|{finding_key(finding)}|{anchor}"
    return hashlib.sha256(raw.encode()).hexdigest()[:20]


def short_id(*parts: object) -> str:
    raw = "|".join(str(p) for p in parts)
    return hashlib.sha256(raw.encode()).hexdigest()[:12]
