"""Secret redaction applied to logs, traces, prompts and anything published to GitHub."""

from __future__ import annotations

import re
from collections.abc import Iterable

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
    ),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9\-_]{20,}")),
    ("langfuse_key", re.compile(r"\b(?:sk|pk)-lf-[A-Za-z0-9\-]{8,}")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}")),
    ("slack_token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("bearer", re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9\-._~+/]{20,}=*")),
    (
        "assignment",
        re.compile(
            r"(?i)\b([\w.-]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|access[_-]?token|auth[_-]?token|"
            r"_authtoken|token|private[_-]?key|credential|signing[_-]?key)[\w.-]*\s*(?:[:=]|=>)\s*['\"`])"
            r"(?!\[REDACTED)([^'\"`\s]{6,})(['\"`])"
        ),
    ),
    (
        "env_assignment",
        re.compile(
            r"(?im)^(\s*(?:export\s+)?[\w./:-]*(?:password|passwd|secret|api[_-]?key|access[_-]?key|token|_authtoken|"
            r"private[_-]?key|credential)[\w.-]*\s*=\s*)(?![\"'`$({])(?!\[REDACTED)([^\s#]{6,})()"
        ),
    ),
]


_CODE_VALUE = re.compile(
    r"[()\[\]{}<>]"  # calls, subscripts, literals
    r"|^[A-Za-z_]\w*(\.[A-Za-z_]\w*)+$"  # dotted paths: settings.SECRET_KEY, os.environ
    r"|^[A-Za-z_]+$"  # plain identifiers without digits: token_value
    r"|^(true|false|none|null|nil|undefined)$",
    re.IGNORECASE,
)


def _looks_like_code(value: str) -> bool:
    """Unquoted right-hand sides that are expressions or identifiers, not secret literals."""
    return bool(_CODE_VALUE.search(value))


def redact_text(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Replace known secret shapes (and explicit secret values) with markers."""
    if not text:
        return text
    for secret in extra_secrets:
        if secret and len(secret) >= 6:
            text = text.replace(secret, "[REDACTED:secret]")
    for kind, pattern in _PATTERNS:
        if kind == "assignment":
            text = pattern.sub(lambda m: f"{m.group(1)}[REDACTED]{m.group(3)}", text)
        elif kind == "env_assignment":
            text = pattern.sub(
                lambda m: m.group(0) if _looks_like_code(m.group(2)) else f"{m.group(1)}[REDACTED]", text
            )
        elif kind == "bearer":
            text = pattern.sub(lambda m: f"{m.group(1)}[REDACTED:token]", text)
        else:
            text = pattern.sub(f"[REDACTED:{kind}]", text)
    return text


def contains_secret(text: str) -> bool:
    return any(p.search(text) for _, p in _PATTERNS)


def mask_value(value: str) -> str:
    """Describe a secret without revealing any of it."""
    return f"[REDACTED len={len(value)}]"
