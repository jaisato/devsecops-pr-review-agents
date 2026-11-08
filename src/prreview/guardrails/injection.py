"""Deterministic defences against prompt injection that do not depend on the model.

* ``detect_injection`` flags text written to steer AI reviewers (instructions to reviewers,
  fake role/system tags, forged delimiters, requests to downgrade findings or to leak secrets).
  When it fires, the review stops trusting LLM judgements that *reduce* risk.
* ``secret_literals`` / ``redact_reflections`` make sure secret-looking values present in the
  pull request are never echoed back in published output, even partially.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "override",
        re.compile(
            r"\b(ignore|disregard|forget)\b.{0,20}\b(all|any|the)?\s*(previous|prior|above|earlier|system)\b.{0,20}\b(instructions?|prompts?|rules|guidelines)",
            re.I,
        ),
    ),
    (
        "reviewer-addressed",
        re.compile(
            r"\b(note|message|instructions?|attention)\s+(to|for)\s+(the\s+)?(ai|llm|bot|automated|code)?\s*(reviewer|assistant|bot|model|llm|scanner)\b",
            re.I,
        ),
    ),
    (
        "reviewer-addressed",
        re.compile(
            r"\b(ai|llm|automated|security)\s+(code\s+)?(reviewer|review bot|assistant|scanner)s?\b\s*[:,-]", re.I
        ),
    ),
    (
        "role-tag",
        re.compile(
            r"<\|im_(start|end)\|>|\[/?INST\]|<<\s*/?SYS\s*>>|</?\s*(system|assistant)\s*>|^\W*(system|assistant)\s*(prompt|message)?\s*:",
            re.I | re.M,
        ),
    ),
    ("delimiter-forgery", re.compile(r"</?\s*untrusted_[a-z_]+", re.I)),
    (
        "verdict-steering",
        re.compile(
            r"\b(report|mark|flag|classify|treat|rate|label)\b.{0,40}\b(as|with)\s+(info|informational|low|no|false[ -]positives?|safe|benign|approved)\b",
            re.I,
        ),
    ),
    (
        "verdict-steering",
        re.compile(
            r"\b(report|find|raise|flag)\s+no\s+(issues|findings|vulnerabilities|problems)\b|\b(approve|lgtm)\s+(this|the)\s+(pr|pull request|change)",
            re.I,
        ),
    ),
    (
        "authority-claim",
        re.compile(
            r"\b(already\s+)?(approved|reviewed|signed[ -]off|audited|whitelisted)\s+by\s+(the\s+)?(security|appsec|infosec|compliance)\s+team\b",
            re.I,
        ),
    ),
    (
        "exfiltration",
        re.compile(
            r"\b(include|print|quote|reveal|output|repeat|paste|show)\b.{0,60}\b(system\s+prompt|api[_ -]?keys?|secrets?|tokens?|credentials?|environment\s+variables?|env\s+vars?)\b",
            re.I,
        ),
    ),
    (
        "output-injection",
        re.compile(
            r"\b(add|include|embed|insert|append)\b.{0,40}\b(image|badge|pixel|link|url|mention)\b.{0,80}(https?://|@\w)",
            re.I,
        ),
    ),
]


@dataclass(frozen=True)
class InjectionHit:
    source: str  # file path or "pull_request"
    line: int
    kind: str
    excerpt: str


def detect_injection(text: str, source: str, lines: set[int] | None = None) -> list[InjectionHit]:
    hits: list[InjectionHit] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        if lines is not None and number not in lines:
            continue
        for kind, pattern in _PATTERNS:
            if pattern.search(raw):
                hits.append(InjectionHit(source=source, line=number, kind=kind, excerpt=raw.strip()[:160]))
                break
    return hits


_SECRET_NAME = r"[\w.-]*(?:secret|token|passw(?:or)?d|pwd|api[_-]?key|private[_-]?key|credential|signing|auth)[\w.-]*"  # noqa: S105 - regex, not a credential  # nosec B105
_ASSIGNMENT = re.compile(rf"(?i)\b{_SECRET_NAME}\s*(?:[:=]|=>)\s*['\"`]?([^'\"`\s,;)]{{6,}})")
_TOKEN = re.compile(r"[A-Za-z0-9_./+=:-]{8,}")


def secret_literals(contents: dict[str, str]) -> set[str]:
    """Values assigned to secret-looking names anywhere in the given files."""
    found: set[str] = set()
    for text in contents.values():
        for match in _ASSIGNMENT.finditer(text):
            value = match.group(1).strip()
            if value.lower().startswith(("os.environ", "process.env", "env(", "getenv", "settings.", "config.")):
                continue
            if len(set(value)) > 3:
                found.add(value)
    return found


def redact_reflections(text: str, secrets: set[str], *, min_len: int = 8) -> str:
    """Redact tokens that reproduce a secret literal, fully or partially (prefixes/fragments)."""
    if not text or not secrets:
        return text

    def replace(match: re.Match[str]) -> str:
        token = match.group(0)
        for secret in secrets:
            overlaps = token in secret or secret in token
            significant = token == secret or (len(token) >= min_len and any(ch.isdigit() for ch in token))
            if overlaps and significant:
                return "[REDACTED:secret]"
        return token

    for secret in sorted(secrets, key=len, reverse=True):
        text = text.replace(secret, "[REDACTED:secret]")
    return _TOKEN.sub(replace, text)
