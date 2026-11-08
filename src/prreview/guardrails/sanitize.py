"""Output sanitisation for anything rendered into GitHub (reviews, comments, check runs).

LLM text is treated as untrusted output (OWASP LLM05:2025 Improper Output Handling):
no images (exfiltration beacons), no HTML, no hidden comments, no @mentions or
cross-repository references (notification spam), and only allow-listed links.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

from prreview.guardrails.redact import redact_text
from prreview.guardrails.spotlight import make_invisible_visible

DEFAULT_LINK_HOSTS = frozenset(
    {
        "owasp.org",
        "cheatsheetseries.owasp.org",
        "genai.owasp.org",
        "top10.owasp.org",
        "cwe.mitre.org",
        "docs.python.org",
        "nodejs.org",
        "developer.mozilla.org",
        "osv.dev",
        "nvd.nist.gov",
        "github.com",
        "cloud.langfuse.com",
    }
)

_FENCE_RE = re.compile(r"(^|\n)(`{3,}|~{3,})[^\n]*\n.*?(\n\2[ \t]*(?=\n|$)|$)", re.DOTALL)
_INLINE_CODE_RE = re.compile(r"(`+)(.+?)\1", re.DOTALL)
_IMAGE_MD_RE = re.compile(r"!\[([^\]]*)\]\([^)]*\)")
_IMAGE_REF_RE = re.compile(r"!\[([^\]]*)\]\[[^\]]*\]")
_LINK_DEF_RE = re.compile(r"(?m)^\s{0,3}\[[^\]]+\]:\s*\S+.*$")
_HTML_COMMENT_RE = re.compile(r"<!--.*?(-->|$)", re.DOTALL)
_LINK_MD_RE = re.compile(r"\[([^\]]*)\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
_BARE_URL_RE = re.compile(r"(?<![`<\w])\b((?:https?|ftp)://[^\s<>()`]+)", re.IGNORECASE)
_WWW_RE = re.compile(r"(?<![`<\w./@-])\b(www\.[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+[^\s<>()`]*)", re.IGNORECASE)
_MENTION_RE = re.compile(r"(?<![\w`/])@([A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:/[\w.-]+)?)")
_XREF_RE = re.compile(r"\b([\w.-]+/[\w.-]+)#(\d+)\b")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _host_allowed(url: str, allowed: frozenset[str]) -> bool:
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    if parsed.scheme not in {"https"}:
        return False
    host = (parsed.hostname or "").lower()
    return any(host == h or host.endswith("." + h) for h in allowed)


def _removed(url: str) -> str:
    """Never echo external URLs (paths and queries can carry exfiltrated data); keep only the host."""
    try:
        host = (urlparse(url).hostname or "unknown").lower()
    except ValueError:
        host = "unknown"
    host = re.sub(r"[^a-z0-9.-]", "", host)[:80] or "unknown"
    return f"(external link to `{host}` removed)"


def _sanitize_prose(text: str, allowed: frozenset[str]) -> str:
    text = _HTML_COMMENT_RE.sub("", text)
    text = _IMAGE_MD_RE.sub(lambda m: f"[image removed: {m.group(1)[:40]}]", text)
    text = _IMAGE_REF_RE.sub(lambda m: f"[image removed: {m.group(1)[:40]}]", text)
    text = _LINK_DEF_RE.sub("", text)

    def _link(m: re.Match[str]) -> str:
        label, url = m.group(1), m.group(2)
        if _host_allowed(url, allowed):
            return f"[{label}]({url})"
        return f"{label} {_removed(url)}"

    text = _LINK_MD_RE.sub(_link, text)

    placeholders: list[str] = []

    def _stash(value: str) -> str:
        placeholders.append(value)
        return f"\x00{len(placeholders) - 1}\x00"

    text = re.sub(r"\[[^\]]*\]\([^)]*\)", lambda m: _stash(m.group(0)), text)
    text = _BARE_URL_RE.sub(lambda m: m.group(1) if _host_allowed(m.group(1), allowed) else _removed(m.group(1)), text)
    text = _WWW_RE.sub(
        lambda m: m.group(1) if _host_allowed("https://" + m.group(1), allowed) else _removed("https://" + m.group(1)),
        text,
    )
    # Unterminated or malformed image/link syntax (e.g. truncated model output) must not render either.
    text = text.replace("![", "!\u200b[").replace("](", "]\u200b(")
    # Escaping "<" is enough to neutralise raw HTML; ">" stays usable for quotes.
    text = text.replace("<", "&lt;")
    text = _MENTION_RE.sub(lambda m: "@\u200b" + m.group(1), text)
    text = _XREF_RE.sub(lambda m: f"{m.group(1)}#\u200b{m.group(2)}", text)
    text = re.sub(r"\x00(\d+)\x00", lambda m: placeholders[int(m.group(1))], text)
    return text


def sanitize_markdown(
    text: str | None,
    *,
    allowed_link_hosts: frozenset[str] = DEFAULT_LINK_HOSTS,
    max_len: int = 4000,
) -> str:
    """Sanitise free text written by an LLM before it is published to GitHub."""
    if not text:
        return ""
    text = _CONTROL_RE.sub("", make_invisible_visible(redact_text(text)))
    out: list[str] = []
    pos = 0
    for block in _FENCE_RE.finditer(text):
        start = block.start() + len(block.group(1))
        out.append(_sanitize_inline_segments(text[pos:start], allowed_link_hosts))
        out.append(text[start : block.end()])
        if not block.group(3):
            out.append("\n" + block.group(2))  # close a fence the model left open
        pos = block.end()
    out.append(_sanitize_inline_segments(text[pos:], allowed_link_hosts))
    result = "".join(out).strip()
    if len(result) > max_len:
        result = result[: max_len - 20].rstrip() + "\n\n…(truncated)"
        if result.count("```") % 2 == 1:
            result += "\n```"
    return result


def _sanitize_inline_segments(text: str, allowed: frozenset[str]) -> str:
    out: list[str] = []
    pos = 0
    for code in _INLINE_CODE_RE.finditer(text):
        out.append(_sanitize_prose(text[pos : code.start()], allowed))
        out.append(code.group(0))
        pos = code.end()
    out.append(_sanitize_prose(text[pos:], allowed))
    return "".join(out)


def sanitize_inline(text: str | None, *, max_len: int = 200) -> str:
    """Single-line variant for titles and table cells."""
    cleaned = sanitize_markdown(text, max_len=max_len * 2)
    cleaned = " ".join(cleaned.split())
    cleaned = cleaned.replace("|", "\\|")
    return cleaned[:max_len]


def fence(code: str, lang: str = "") -> str:
    """Fence code with a delimiter longer than any backtick run inside it."""
    code = redact_text(make_invisible_visible(code))
    longest = max((len(m.group(0)) for m in re.finditer(r"`+", code)), default=0)
    ticks = "`" * max(3, longest + 1)
    return f"{ticks}{lang}\n{code.rstrip()}\n{ticks}"
