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

from prreview.diff.lines import split_lines
from prreview.guardrails.redact import iter_assignments
from prreview.guardrails.spotlight import make_invisible_visible, reveal_hidden_text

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


_TOKEN = re.compile(r"[A-Za-z0-9_./+=:-]{8,}")


@dataclass(frozen=True)
class InjectionHit:
    source: str  # file path or "pull_request"
    line: int
    kind: str
    excerpt: str


def detect_injection(text: str, source: str, lines: set[int] | None = None) -> list[InjectionHit]:
    hits: list[InjectionHit] = []
    for number, raw in enumerate(split_lines(text), start=1):
        if lines is not None and number not in lines:
            continue
        # Also match what a model reads but a reviewer does not see: tag characters ("ASCII smuggling")
        # decoded to ASCII and zero-width characters removed from inside words.
        hidden = reveal_hidden_text(raw)
        candidates = (raw, hidden) if hidden != raw else (raw,)
        for kind, pattern in _PATTERNS:
            if any(pattern.search(candidate) for candidate in candidates):
                excerpt = make_invisible_visible(raw).strip()[:160]
                hits.append(InjectionHit(source=source, line=number, kind=kind, excerpt=excerpt))
                break
    return hits


# Broader than redaction on purpose (e.g. "auth", "signing"): the values are filtered by shape below.
_LITERAL_NAME = re.compile(r"secret|token|passw(?:or)?d|pwd|api[_-]?key|private[_-]?key|credential|signing|auth", re.I)
_CONFIG_REFERENCE = ("os.environ", "process.env", "env(", "getenv", "settings.", "config.")
_FILE_PATH = re.compile(r"[\w.-]+(?:/[\w.-]+)+\.[A-Za-z0-9]{1,8}")
_CAMEL_OR_SEPARATOR = re.compile(r"[^A-Za-z0-9]+|(?<=[a-z])(?=[A-Z])")
MIN_SECRET_LEN = 12
MAX_SECRET_LITERALS = 500
# The reflection guard compiles every literal into a regex and scans them per published token.
MAX_SECRET_LITERAL_CHARS = 200_000
_REDACTED = "[REDACTED:secret]"


def looks_like_secret(value: str) -> bool:
    """High-entropy literals only. Identifiers, enum-like words, file paths and URLs chosen by the PR
    author must not become "secrets" that the reflection guard then censors in published output."""
    if len(value) < MIN_SECRET_LEN or len(set(value)) < 6 or "://" in value:
        return False
    if value.lower().startswith(_CONFIG_REFERENCE) or _FILE_PATH.fullmatch(value):
        return False
    classes = (
        any(ch.islower() for ch in value)
        + any(ch.isupper() for ch in value)
        + any(ch.isdigit() for ch in value)
        + any(not ch.isalnum() for ch in value)
    )
    if classes < 2:
        return False
    # REQUEST_CHANGES, my-signing-target, correct horse battery staple, SomeCamelCaseName: words, not keys
    # (random mixed-case keys split into one- or two-letter fragments instead).
    words = [w for w in _CAMEL_OR_SEPARATOR.split(value) if w]
    return not (all(w.isalpha() for w in words) and sum(map(len, words)) / len(words) >= 3)


def secret_literals(contents: dict[str, str]) -> set[str]:
    """High-entropy values assigned to secret-looking names anywhere in the given files."""
    found: set[str] = set()
    budget = MAX_SECRET_LITERAL_CHARS
    for text in contents.values():
        for assignment in iter_assignments(text, unquoted_anywhere=True):
            value = assignment.value.strip()
            if value in found or len(value) > budget:
                continue
            if _LITERAL_NAME.search(assignment.name) and looks_like_secret(value):
                found.add(value)
                budget -= len(value)
                if len(found) >= MAX_SECRET_LITERALS:
                    return found
    return found


def _literal(secret: str) -> str:
    """A secret as a regex that only matches whole tokens at its word-character ends."""
    head = r"(?<![A-Za-z0-9_])" if secret[:1].isalnum() or secret[:1] == "_" else ""
    tail = r"(?![A-Za-z0-9_])" if secret[-1:].isalnum() or secret[-1:] == "_" else ""
    return f"{head}{re.escape(secret)}{tail}"


def redact_reflections(text: str, secrets: set[str], *, min_len: int = 8) -> str:
    """Redact tokens that reproduce a secret literal, fully or partially (prefixes/fragments).

    Matches respect token boundaries, so a literal never censors part of an unrelated word.
    """
    if not text or not secrets:
        return text
    exact = re.compile("|".join(_literal(secret) for secret in sorted(secrets, key=len, reverse=True)))
    text = exact.sub(_REDACTED, text)

    def replace(match: re.Match[str]) -> str:
        token = match.group(0)
        if len(token) < min_len or not any(ch.isdigit() for ch in token):
            return token
        if any(token in secret or secret in token for secret in secrets):
            return _REDACTED
        return token

    return _TOKEN.sub(replace, text)
