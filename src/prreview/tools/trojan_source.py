"""Trojan Source (CVE-2021-42574 / CVE-2021-42694) and homoglyph detector.

Runs in the worker on changed file contents: it only inspects text, never executes it.
"""

from __future__ import annotations

import re
import unicodedata

from prreview.diff.lines import split_lines
from prreview.domain.fingerprint import compute_fingerprint, short_id
from prreview.domain.models import Evidence, EvidenceKind, Finding, FindingSource, Location, Severity
from prreview.domain.owasp import owasp_for_cwes

BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
ZERO_WIDTH = re.compile("[\u200b-\u200d\u2060\ufeff]")
# Line breaks for Python ("\r") or JavaScript ("\r", U+2028, U+2029) but not for git and GitHub: code
# after them runs on a line that the diff, and the line numbers reported by tools, disagree about.
LINE_TERMINATOR = re.compile("[\r\u2028\u2029]")
_IDENTIFIER = re.compile(r"[^\W\d][\w]*", re.UNICODE)
_CONFUSABLE_SCRIPTS = ("CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE")


def _mixed_script(identifier: str) -> bool:
    has_ascii = any(ch.isascii() and ch.isalpha() for ch in identifier)
    if not has_ascii:
        return False
    for ch in identifier:
        if ch.isascii():
            continue
        name = unicodedata.name(ch, "")
        if name.startswith(_CONFUSABLE_SCRIPTS):
            return True
    return False


def scan_trojan_source(path: str, content: str, changed_lines: set[int]) -> list[Finding]:
    findings: list[Finding] = []
    for number, raw_line in enumerate(split_lines(content), start=1):
        line = raw_line
        if changed_lines and number not in changed_lines:
            continue
        if number == 1:
            line = line.removeprefix("\ufeff")
        kinds: list[tuple[str, str, Severity]] = []
        if BIDI.search(line):
            kinds.append(("bidi", "Bidirectional control character (Trojan Source)", Severity.HIGH))
        if ZERO_WIDTH.search(line):
            kinds.append(("zero-width", "Zero-width character in source", Severity.MEDIUM))
        if LINE_TERMINATOR.search(line):
            kinds.append(("line-terminator", "Line break that GitHub does not show as a new line", Severity.MEDIUM))
        for ident in _IDENTIFIER.findall(line):
            if _mixed_script(ident):
                kinds.append(
                    (
                        "homoglyph",
                        f"Mixed-script identifier '{ident.encode('unicode_escape').decode()}' (homoglyph attack)",
                        Severity.HIGH,
                    )
                )
                break
        for rule, title, severity in kinds:
            visible = line.encode("unicode_escape").decode()[:200]
            finding = Finding(
                id=f"sast:trojan-source:{short_id(path, number, rule)}",
                source=FindingSource.SAST,
                tool="trojan-source",
                rule_id=f"trojan-source.{rule}",
                title=title,
                description=(
                    "Invisible or look-alike Unicode characters can make code render differently from how it "
                    "is executed, hiding malicious logic from reviewers (CVE-2021-42574, CVE-2021-42694)."
                ),
                severity=severity,
                confidence=0.95,
                cwe=["CWE-1007"] if rule == "homoglyph" else ["CWE-451"],
                owasp=owasp_for_cwes(["CWE-451"]),
                location=Location(path=path, start_line=number),
                snippet=visible,
                remediation="Remove the invisible/look-alike characters or escape them explicitly (e.g. \\u202e).",
                evidence=[
                    Evidence(kind=EvidenceKind.TROJAN_SOURCE, detail=f"{rule} character detected deterministically")
                ],
            )
            finding.fingerprint = compute_fingerprint(finding)
            findings.append(finding)
    return findings
