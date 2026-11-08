"""Secret redaction applied to logs, traces, prompts and anything published to GitHub.

Every pattern runs in linear time: the inputs include attacker-controlled files with arbitrarily long
lines, so repeated quantifiers start only at the beginning of a run and assignment names are bounded.
Values are deliberately unbounded: with a length limit, a longer secret would pass through whole or lose
only its head. Each value run ends at its delimiter, so a failed attempt never rescans the same text.

This is a filter for the common shapes of a secret, not a proof: a value built by an expression still passes.
It is one layer; Gitleaks in the sandbox and the reflection guard on published output are the others.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass

# Names whose value is redacted before text leaves the worker (prompts, logs, published output).
SECRET_NAME = re.compile(
    r"passw(?:or)?d|pwd|secret|api[_-]?key|access[_-]?key|token|private[_-]?key|credential|signing[_-]?key",
    re.IGNORECASE,
)

_RUN = r"(?<![A-Za-z0-9_-])"  # start of a token run, so that a long run is scanned once, not once per position
_PROVIDER_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("anthropic_key", re.compile(_RUN + r"sk-ant-[A-Za-z0-9\-_]{20,}")),
    ("langfuse_key", re.compile(_RUN + r"(?:sk|pk)-lf-[A-Za-z0-9\-]{8,}")),
    ("openai_key", re.compile(_RUN + r"sk-(?:proj-)?[A-Za-z0-9_\-]{20,}")),
    ("slack_token", re.compile(_RUN + r"xox[abposr]-[A-Za-z0-9-]{10,}")),
    ("slack_webhook", re.compile(r"https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9_/-]{8,}")),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}")),
    ("jwt", re.compile(_RUN + r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
]
_BEARER = re.compile(r"(?i)\b((?:bearer|basic)\s+)[A-Za-z0-9\-._~+/]{20,}=*")
# scheme://user:password@host - the password may itself contain "@", so it runs to the last "@" before "/".
_URL_CREDENTIALS = re.compile(r"(?i)(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{0,30}://[^\s/:@]*:)([^\s/]+)(@)")
_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")

_END_OF_LINE = r"(?=\n|\Z)"
_ESCAPE = r"\\(?:.|" + _END_OF_LINE + ")"


def _quoted(group: str, quote: str) -> str:
    """A value of six or more characters, escapes included.

    The closing quote is optional at the end of a line: text cut to fit a prompt has lost it, and redaction
    runs after. Plain characters and escapes cannot match the same text, so the loop does not backtrack.
    """
    plain = rf"[^{quote}\\\n]"
    return (
        rf"{quote}(?=(?:{plain}|{_ESCAPE}){{6}})(?P<{group}>{plain}*(?:{_ESCAPE}{plain}*)*)(?:{quote}|{_END_OF_LINE})"
    )


# Python's b"" and r"" hold literals; f"" is left out because it holds expressions.
_QUOTED_VALUE = rf"(?:[rRbBuU]{{1,2}})?(?:{_quoted('dq', chr(34))}|{_quoted('sq', chr(39))}|{_quoted('bq', chr(96))})"
# API_KEY = ("first" "second"): the opening parenthesis stays in the separator, later fragments go with the value.
_OPEN_PAREN = r"(?:\([ \t\n]*)?"
_MORE_FRAGMENTS = r"(?P<more>(?:[ \t\n]+(?:[rRbBuU]{1,2})?(?:\"[^\"\n]+\"|'[^'\n]+'))*)"
# name = "value" / name: 'value' / {"name": "value"} / headers['name'] = `value` / name := "value" / name => "value"
_QUOTED_ASSIGNMENT = re.compile(
    r"(?<![\w.-])(?P<name>[\w.-]{1,100})(?P<sep>['\"]?\]?\s*(?:=>|:=|[:=])\s*"
    + _OPEN_PAREN
    + ")"
    + _QUOTED_VALUE
    + _MORE_FRAGMENTS
)
# name: str = "value" / name?: string | null = "value". A pass of its own: in API_KEY: str = "x" the pattern above
# sees an assignment to "str", and in note: password = "x" this one sees "note"; together they cover both readings.
_ANNOTATED_ASSIGNMENT = re.compile(
    r"(?<![\w.-])(?P<name>[\w.-]{1,100})"
    r"(?P<sep>\??:[ \t]*[\w.\[\]<>|&?][\w.\[\]<>|&? \t]{0,80}?=(?![=>])[ \t]*"
    + _OPEN_PAREN
    + ")"
    + _QUOTED_VALUE
    + _MORE_FRAGMENTS
)
# name = """value""" (also annotated, multi-line, or cut before its closing quotes). Only secret names match: consuming
# any other triple-quoted string here would hide the assignments inside it from every pattern of this pass.
_TRIPLE_QUOTED_ASSIGNMENT = re.compile(
    r"(?<![\w.-])(?P<name>(?=[\w.-]{0,100}?(?i:" + SECRET_NAME.pattern + r"))[\w.-]{1,100})"
    r"(?P<sep>(?:\??:[ \t]*[\w.\[\]<>|&?][\w.\[\]<>|&? \t]{0,80}?=(?![=>])|['\"]?\]?\s*[:=])[ \t]*" + _OPEN_PAREN + r")"
    r"(?:[rRbBuU]{1,2})?(?P<quotes>\"\"\"|\'\'\')(?=(?s:.){6})(?P<value>(?s:.*?))(?:(?P=quotes)|\Z)"
)
# Unquoted NAME=value / name: value at the start of a line (.env files, shell, YAML, .npmrc), also behind the
# +/- of a diff or the "> 12 | " of a numbered view: patches reach the traces, numbered views the prompts.
_LINE_ASSIGNMENT = re.compile(
    r"(?m)^(?P<lead>(?:[> ] *\d+ \| |[-+])?[ \t]*(?:export[ \t]+)?)(?P<name>[\w./:-]{1,100})(?P<sep>[ \t]*[=:][ \t]*)"
    r"(?!(?:[rRbBuUfF]{1,2})?[\"'`$({\[])(?P<value>[^\s#]{6,})"
)
# Unquoted name=value anywhere (keyword arguments, query strings); only used to collect literals.
_INLINE_ASSIGNMENT = re.compile(r"(?<![\w.-])(?P<name>[\w.-]{1,100})\s*(?:=>|:=|[:=])\s*(?P<value>[^\s'\"`,;)\]}]{6,})")

# ?api_key=value&... in a URL: the value is unquoted and nowhere near the start of a line.
_QUERY_PARAMETER = re.compile(r"(?P<lead>[?&])(?P<name>[\w.-]{1,100})=(?P<value>[^&\s'\"`#]{6,})")

_CODE_VALUE = re.compile(
    r"^[A-Za-z_][\w.]*[(\[<][^)\]>]*[)\]>]*$"  # one call, subscript or generic: nothing follows its closing bracket
    r"|^[(\[{<]"  # literals and templates
    r"|^[A-Za-z_]\w*(\.[A-Za-z_]\w*)+$"  # dotted paths: settings.SECRET_KEY, os.environ
    r"|^[A-Za-z_]+$"  # plain identifiers without digits: token_value
    r"|^(true|false|none|null|nil|undefined)$",
    re.IGNORECASE,
)


def _looks_like_code(value: str) -> bool:
    """Unquoted right-hand sides that are expressions or identifiers, not secret literals."""
    return bool(_CODE_VALUE.search(value))


@dataclass(frozen=True)
class Assignment:
    name: str
    value: str
    quoted: bool


def iter_assignments(text: str, *, unquoted_anywhere: bool = False) -> Iterator[Assignment]:
    """Literal values assigned to any name (callers filter on the name); linear time."""
    for match in _TRIPLE_QUOTED_ASSIGNMENT.finditer(text):
        yield Assignment(match.group("name"), match.group("value"), quoted=True)
    for quoted in (_QUOTED_ASSIGNMENT, _ANNOTATED_ASSIGNMENT):
        for match in quoted.finditer(text):
            value = match.group("dq") or match.group("sq") or match.group("bq") or ""
            yield Assignment(match.group("name"), value, quoted=True)
    # The line pattern keeps punctuation that ends a value for the inline one (a8f3(k2j9)...).
    for pattern in (_LINE_ASSIGNMENT, _INLINE_ASSIGNMENT) if unquoted_anywhere else (_LINE_ASSIGNMENT,):
        for match in pattern.finditer(text):
            value = match.group("value")
            if not _looks_like_code(value):
                yield Assignment(match.group("name"), value, quoted=False)


def _redact_private_keys(text: str) -> str:
    """PEM/PGP private key blocks, including unterminated ones (redacted up to the end of the text)."""
    out: list[str] = []
    pos = 0
    while (begin := _PEM_BEGIN.search(text, pos)) is not None:
        out.append(text[pos : begin.start()])
        out.append("[REDACTED:private_key]")
        end = _PEM_END.search(text, begin.end())
        pos = len(text) if end is None else end.end()
    out.append(text[pos:])
    return "".join(out)


def _redact_quoted(match: re.Match[str]) -> str:
    value = match.group("dq") or match.group("sq") or match.group("bq") or ""
    if not SECRET_NAME.search(match.group("name")) or value.startswith("[REDACTED"):
        return match.group(0)
    quote = '"' if match.group("dq") else "'" if match.group("sq") else "`"
    return f"{match.group('name')}{match.group('sep')}{quote}[REDACTED]{quote}"


def _redact_triple_quoted(match: re.Match[str]) -> str:
    quotes = match.group("quotes")
    return f"{match.group('name')}{match.group('sep')}{quotes}[REDACTED]{quotes}"


def _redact_line(match: re.Match[str]) -> str:
    value = match.group("value")
    name = match.group("name")
    # NAME=value with no spaces is an .env or shell line, where a value that reads like an identifier is still a value.
    env_style = match.group("sep") == "=" and name.isupper()
    if not SECRET_NAME.search(name) or value.startswith("[REDACTED") or (_looks_like_code(value) and not env_style):
        return match.group(0)
    return f"{match.group('lead')}{match.group('name')}{match.group('sep')}[REDACTED]"


def _redact_query(match: re.Match[str]) -> str:
    value = match.group("value")
    if not SECRET_NAME.search(match.group("name")) or value.startswith("[REDACTED") or _looks_like_code(value):
        return match.group(0)
    return f"{match.group('lead')}{match.group('name')}=[REDACTED]"


_REDACTIONS: list[Callable[[str], str]] = [
    _redact_private_keys,
    *[
        (lambda text, kind=kind, pattern=pattern: pattern.sub(f"[REDACTED:{kind}]", text))
        for kind, pattern in _PROVIDER_PATTERNS
    ],
    lambda text: _BEARER.sub(lambda m: f"{m.group(1)}[REDACTED:token]", text),
    lambda text: _URL_CREDENTIALS.sub(lambda m: f"{m.group(1)}[REDACTED]{m.group(3)}", text),
    lambda text: _TRIPLE_QUOTED_ASSIGNMENT.sub(_redact_triple_quoted, text),
    lambda text: _QUOTED_ASSIGNMENT.sub(_redact_quoted, text),
    lambda text: _ANNOTATED_ASSIGNMENT.sub(_redact_quoted, text),
    lambda text: _LINE_ASSIGNMENT.sub(_redact_line, text),
    lambda text: _QUERY_PARAMETER.sub(_redact_query, text),
]


def redact_text(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Replace known secret shapes (and explicit secret values) with markers."""
    if not text:
        return text
    for secret in extra_secrets:
        if secret and len(secret) >= 6:
            text = text.replace(secret, "[REDACTED:secret]")
    for redaction in _REDACTIONS:
        text = redaction(text)
    return text


def contains_secret(text: str) -> bool:
    return bool(text) and redact_text(text) != text


def mask_value(value: str) -> str:
    """Describe a secret without revealing any of it."""
    return f"[REDACTED len={len(value)}]"
