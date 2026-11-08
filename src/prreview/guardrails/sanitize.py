"""Output sanitisation for anything rendered into GitHub (reviews, comments, check runs).

LLM text is treated as untrusted output (OWASP LLM05:2025 Improper Output Handling). It is not
patched with regular expressions: it is parsed as CommonMark (plus the GFM tables and strikethrough
that GitHub renders) and safe markdown is re-emitted from the parse tree.

* Text nodes have every markdown metacharacter escaped; bare URLs, @mentions, cross-repository
  references and character references are neutralised whatever precedes them.
* Inline code and code blocks are re-emitted with delimiters their content cannot close.
* Images never survive (only their alt text, as plain text); raw HTML is escaped, HTML comments dropped.
* Links survive only to allow-listed https hosts; any other link keeps its text and shows the host only.
* Inputs are truncated before they are parsed, never the rendered output, so a cut cannot reopen a
  code span, a fence or a link.
"""

from __future__ import annotations

import html
import re
from collections.abc import Callable, Sequence
from functools import cache
from urllib.parse import quote, urlsplit

from markdown_it import MarkdownIt
from markdown_it.tree import SyntaxTreeNode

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
TRUNCATED = "…(truncated)"

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
# Any scheme, not only the ones GitHub autolinks today, and wherever it starts (after "_", "<", a digit...).
_URL_RE = re.compile(r"(?i)(?:[a-z][a-z0-9+.-]*://|www\.)[^\s<>\"'`]*")
_URL_TRAILING = ".,:;!?*_~'\""
# Every "@" before a word character: mentions, teams, e-mail/mailto/xmpp autolinks and owner/repo@sha references.
_AT_RE = re.compile(r"@(?=\w)")
_ISSUE_XREF_RE = re.compile(r"(/[\w.-]+)#(?=\d)")
_ENTITY_RE = re.compile(r"&(?=#[0-9]{1,7};|#[xX][0-9a-fA-F]{1,6};|[A-Za-z][A-Za-z0-9]{1,31};)")
_ALWAYS_ESCAPED = frozenset("\\`*[]|~$")
# Block markers at the start of a line: ATX headings, quotes, list items, setext underlines and
# thematic breaks ("---", "==="), single-column table delimiter rows (":---").
_LINE_START_RE = re.compile(r"#{1,6}(?=[ \t]|$)|>|[-+](?=[ \t]|$|-)|=|:(?=-)|\d{1,9}[.)](?=[ \t]|$)")
_HOST_RE = re.compile(r"[a-z0-9.-]+")
# github.com links that GitHub turns into cross-references (timeline events) in other repositories.
_GITHUB_XREF_PATH = re.compile(
    r"^/[^/]+/[^/]+/(?:issues|pull|pulls|discussions|commit|commits|compare)(?:/|$)", re.IGNORECASE
)
_FENCE_LANG_RE = re.compile(r"[A-Za-z0-9_+#.-]{1,24}")
# Fence languages that GitHub renders as something other than code (or as an applicable suggestion).
_ACTIVE_FENCE_LANGS = frozenset({"math", "mermaid", "geojson", "topojson", "stl", "suggestion"})
_ZWSP = "\u200b"
_BREAKS = ("\n", "\\\n")


@cache
def _parser() -> MarkdownIt:
    return MarkdownIt("commonmark", {"html": True}).enable(["table", "strikethrough"])


def _prepare(text: str) -> str:
    return _CONTROL_RE.sub("", make_invisible_visible(redact_text(text)))


def allowed_href(url: str, allowed: frozenset[str] = DEFAULT_LINK_HOSTS) -> str | None:
    """A rebuilt, percent-encoded https URL if ``url`` points to an allow-listed host, else ``None``."""
    if "\\" in url or any(ord(ch) < 0x21 for ch in url):
        return None
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    host = (parts.hostname or "").lower().rstrip(".")
    if parts.scheme.lower() != "https" or "@" in parts.netloc or port not in (None, 443):
        return None
    if not _HOST_RE.fullmatch(host) or not any(host == h or host.endswith("." + h) for h in allowed):
        return None
    if host == "github.com" and _GITHUB_XREF_PATH.match(parts.path):
        return None
    safe = "/:@!$&*+,;=%-._~"
    href = f"https://{host}{quote(parts.path, safe=safe)}"
    if parts.query:
        href += "?" + quote(parts.query, safe=safe + "?")
    if parts.fragment:
        href += "#" + quote(parts.fragment, safe=safe + "?")
    return href


def _removed(url: str) -> str:
    """Never echo external URLs (paths and queries can carry exfiltrated data); keep only the host."""
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        host = ""
    host = re.sub(r"[^a-z0-9.-]", "", host)[:80]
    while host.startswith("www."):
        host = host[4:]  # a "www." host would be autolinked if it ever ended up outside the code span
    return f"(external link to `{host}` removed)" if host else "(external link removed)"


def _neutralise_refs(text: str) -> str:
    """Break @mentions, e-mail autolinks and cross-repository references with a zero-width space."""
    text = _AT_RE.sub("@" + _ZWSP, text)
    return _ISSUE_XREF_RE.sub(lambda m: f"{m.group(1)}#{_ZWSP}", text)


def _escape(text: str) -> str:
    """Escape text so that CommonMark/GFM renders it literally, whatever surrounds it on the line."""
    out: list[str] = []
    last = len(text) - 1
    for i, ch in enumerate(text):
        if ch in _ALWAYS_ESCAPED:
            out.append("\\" + ch)
        elif ch == "_":
            before = text[i - 1] if i > 0 else ""
            after = text[i + 1] if i < last else ""
            # An underscore between two ASCII alphanumerics can never open or close emphasis.
            inert = before.isascii() and before.isalnum() and after.isascii() and after.isalnum()
            out.append("_" if inert else "\\_")
        elif ch == "<":
            out.append("&lt;")
        elif ch == "&" and _ENTITY_RE.match(text, i):
            out.append("&amp;")
        elif ch == "(" and i > 0 and text[i - 1] == "]":
            out.append("\\(")
        else:
            out.append(ch)
    return "".join(out)


def _escape_line_start(escaped: str) -> str:
    """Block markers (headings, quotes, lists, setext/thematic breaks, table delimiters) at a line start."""
    match = _LINE_START_RE.match(escaped)
    if match is None:
        return escaped
    if escaped[0].isdigit():
        cut = match.end() - 1
        return f"{escaped[:cut]}\\{escaped[cut:]}"
    return "\\" + escaped


def _trim_url(url: str) -> str:
    while url:
        if url[-1] in _URL_TRAILING or (url[-1] == ")" and url.count(")") > url.count("(")):
            url = url[:-1]
        else:
            break
    return url


def _unescaped_tail(text: str, char: str) -> bool:
    if not text.endswith(char):
        return False
    backslashes = len(text) - 1 - len(text[:-1].rstrip("\\"))
    return backslashes % 2 == 0


def _join(pieces: Sequence[str]) -> str:
    """Concatenate rendered pieces without letting "]" + "(" or "!" + "[" form link or image syntax,
    or two code spans merge their backtick delimiters into one run (which shifts every later pairing)."""
    out: list[str] = []
    for piece in pieces:
        if not piece:
            continue
        if out and piece.startswith("`") and out[-1].endswith("`"):
            out.append(" ")
        if out and piece.startswith("[") and _unescaped_tail(out[-1], "!"):
            out[-1] = out[-1][:-1] + "\\!"
        out.append("\\" + piece if out and piece.startswith("(") and out[-1].endswith("]") else piece)
    return "".join(out)


def code_span(value: object, *, table: bool = False) -> str:
    """A code span that a value cannot break out of (delimiter longer than any backtick run inside).

    In a GFM table cell ``table=True`` also escapes ``|``: tables are split into cells before code
    spans are parsed, so a raw pipe would end the cell (and the code span) early.
    """
    text = " ".join(redact_text(make_invisible_visible(str(value or ""))).split())[:300]
    if not text:
        return "` `"
    if table:
        text = text.replace("|", "\\|")
    longest = max((len(m.group(0)) for m in re.finditer(r"`+", text)), default=0)
    ticks = "`" * (longest + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{ticks}{pad}{text}{pad}{ticks}"


def html_text(value: object, *, max_len: int = 300) -> str:
    """Single-line text for raw-HTML contexts such as ``<summary>``, where markdown escapes do not apply:
    HTML-escaped, with URLs, @mentions and cross-repository references neutralised."""
    text = " ".join(_prepare(str(value or "")).split())[:max_len]
    pieces: list[str] = []
    pos = 0
    for match in _URL_RE.finditer(text):
        url = _trim_url(match.group(0))
        if not url:
            continue
        pieces.append(text[pos : match.start()])
        pieces.append(_removed(url if "://" in url else "https://" + url).replace("`", ""))
        pos = match.start() + len(url)
    pieces.append(text[pos:])
    return html.escape(_neutralise_refs("".join(pieces)))


def fence(code: str, lang: str = "") -> str:
    """Fence code with a delimiter longer than any backtick run inside it."""
    code = redact_text(make_invisible_visible(code))
    longest = max((len(m.group(0)) for m in re.finditer(r"`+", code)), default=0)
    ticks = "`" * max(3, longest + 1)
    lang = lang if _FENCE_LANG_RE.fullmatch(lang) else ""
    return f"{ticks}{lang}\n{code.rstrip()}\n{ticks}"


def _fence_lang(info: str) -> str:
    words = info.split()
    lang = words[0] if words else ""
    if not _FENCE_LANG_RE.fullmatch(lang) or lang.lower() in _ACTIVE_FENCE_LANGS:
        return ""
    return lang


def _parse_failed(exc: Exception) -> None:
    from prreview.logging import get_logger  # prreview.logging imports the guardrails package

    get_logger(__name__).warning("markdown_parse_failed", error=exc.__class__.__name__)


def _prefix_lines(body: str, first: str, rest: str, blank: str = "") -> str:
    """Prefix the lines of a container's content. A blockquote must keep its marker on blank lines:
    an empty line would end the quote and cut a fenced block inside it open."""
    lines = body.split("\n")
    out = [(first + lines[0]) if lines[0] else first.rstrip()]
    out.extend((rest + line) if line else blank for line in lines[1:])
    return "\n".join(out)


class _Emitter:
    """Re-emits a markdown-it syntax tree as markdown that GitHub renders without any active content."""

    def __init__(self, allowed: frozenset[str], *, context_free: bool = False) -> None:
        self.allowed = allowed
        # Output whose destination is unknown (a table cell or a list item): a code span containing "|"
        # would need "\|" in a table but would show the backslash elsewhere, so it becomes escaped text.
        self.context_free = context_free

    # ------------------------------------------------------------------ entry points
    def document(self, text: str) -> str:
        try:
            # The trailing newline also sidesteps markdown-it-py rules that index past an empty last line.
            tree = SyntaxTreeNode(_parser().parse(text + "\n"))
        except Exception as exc:  # a parser bug must not stop publication: fall back to escaped plain text
            _parse_failed(exc)
            return self._text_lines(text)
        return "\n\n".join(self._blocks(tree.children)).strip()

    def line(self, text: str) -> str:
        try:
            tree = SyntaxTreeNode(_parser().parseInline(text))
        except Exception as exc:
            _parse_failed(exc)
            return self._text(text, line_start=True).strip()
        children = tree.children[0].children if tree.children else []
        return self._inline(children, table=True, line_start=True).strip()

    # ------------------------------------------------------------------ blocks
    def _blocks(self, nodes: Sequence[SyntaxTreeNode]) -> list[str]:
        return [rendered for node in nodes if (rendered := self._block(node))]

    def _block(self, node: SyntaxTreeNode) -> str:
        kind = node.type
        if kind == "paragraph":
            return self._inline_of(node, line_start=True)
        if kind == "heading":
            inner = self._inline_of(node, line_start=False)
            if inner and not inner[0].isspace() and not inner[-1].isspace():
                return f"**{inner}**"
            return self._inline_of(node, line_start=True)
        if kind == "fence":
            return fence(node.content, _fence_lang(node.info))
        if kind == "code_block":
            return fence(node.content)
        if kind == "hr":
            return "***"
        if kind == "blockquote":
            return _prefix_lines("\n\n".join(self._blocks(node.children)), "> ", "> ", ">")
        if kind in ("bullet_list", "ordered_list"):
            return self._list(node)
        if kind == "table":
            return self._table(node)
        if kind == "html_block":
            return self._html_block(node.content)
        if node.children:
            return "\n\n".join(self._blocks(node.children))
        return self._text_lines(node.content)

    def _list(self, node: SyntaxTreeNode) -> str:
        ordered = node.type == "ordered_list"
        try:
            start = min(max(int(node.attrs.get("start", 1)), 0), 999_999)
        except (TypeError, ValueError):
            start = 1
        tight = all(child.hidden for item in node.children for child in item.children if child.type == "paragraph")
        items: list[str] = []
        for index, item in enumerate(node.children):
            marker = f"{start + index}. " if ordered else "- "
            parts: list[str] = []
            previous: SyntaxTreeNode | None = None
            for child in item.children:
                rendered = self._block(child)
                if not rendered:
                    continue
                if parts:
                    # Siblings are separated by a blank line: without one, adjacent quotes merge and a list
                    # that cannot interrupt a paragraph (e.g. "2. ...") would turn its content into prose.
                    # The one exception keeps tight nested lists tight: a bullet or "1." list after a paragraph.
                    first_item = rendered.split("\n", 1)[0]
                    nested = (child.type == "bullet_list" and first_item.startswith("- ")) or (
                        child.type == "ordered_list" and first_item.startswith("1. ")
                    )
                    safe = tight and previous is not None and previous.type == "paragraph" and nested
                    parts.append("\n" if safe else "\n\n")
                parts.append(rendered)
                previous = child
            items.append(_prefix_lines("".join(parts), marker, " " * len(marker)))
        return ("\n" if tight else "\n\n").join(items)

    def _table(self, node: SyntaxTreeNode) -> str:
        rows: list[list[str]] = []
        aligns: list[str] = []
        for section in node.children:
            for row in section.children:
                cells: list[str] = []
                for cell in row.children:
                    if section.type == "thead":
                        aligns.append(str(cell.attrs.get("style", "")))
                    inline = cell.children[0].children if cell.children else []
                    cells.append(" ".join(self._inline(inline, table=True, line_start=False).split()))
                rows.append(cells)
        if not rows:
            return ""
        width = len(rows[0])
        delimiter = [
            {"text-align:left": ":---", "text-align:right": "---:", "text-align:center": ":---:"}.get(a, "---")
            for a in aligns[:width]
        ] + ["---"] * (width - len(aligns))
        lines = [rows[0], delimiter, *[(r + [""] * width)[:width] for r in rows[1:]]]
        return "\n".join("| " + " | ".join(cells) + " |" for cells in lines)

    def _html_block(self, content: str) -> str:
        if content.lstrip().startswith("<!--"):
            return ""  # hidden comments are dropped: reviewers cannot see them, models can
        return self._text_lines(content)

    def _text_lines(self, content: str) -> str:
        return "\n".join(self._text(line, line_start=True) for line in content.rstrip("\n").split("\n")).strip()

    # ------------------------------------------------------------------ inline
    def _inline_of(self, node: SyntaxTreeNode, *, line_start: bool) -> str:
        inline = node.children[0].children if node.children else []
        return self._inline(inline, table=False, line_start=line_start)

    def _inline(self, nodes: Sequence[SyntaxTreeNode], *, table: bool, line_start: bool, in_link: bool = False) -> str:
        # Plain-text runs are merged before they are neutralised, so that nodes rendered as nothing or as
        # plain text (comments, labels of removed links, image notes) cannot glue "@" + "user",
        # "https:" + "//host" or "&" + "#64;" together across node boundaries.
        segments: list[tuple[bool, str]] = []
        self._collect(nodes, segments, table=table, in_link=in_link)
        pieces: list[str] = []
        at_start = line_start
        for is_text, value in segments:
            piece = self._text(value, line_start=at_start, in_link=in_link) if is_text else value
            if piece in _BREAKS:
                pieces.append(piece)
                at_start = True
            elif piece:
                pieces.append(piece)
                at_start = False
        return _join(pieces)

    def _collect(
        self, nodes: Sequence[SyntaxTreeNode], segments: list[tuple[bool, str]], *, table: bool, in_link: bool
    ) -> None:
        def text(value: str) -> None:
            if segments and segments[-1][0]:
                segments[-1] = (True, segments[-1][1] + value)
            else:
                segments.append((True, value))

        for node in nodes:
            kind = node.type
            if kind == "text":
                text(node.content)
            elif kind in ("softbreak", "hardbreak"):
                if table:
                    text(" ")
                else:
                    segments.append((False, _BREAKS[0] if kind == "softbreak" else _BREAKS[1]))
            elif kind == "code_inline":
                if self.context_free and "|" in node.content:
                    text(node.content)
                else:
                    segments.append((False, code_span(node.content, table=table)))
            elif kind in ("em", "strong", "s"):
                mark = {"em": "*", "strong": "**", "s": "~~"}[kind]
                inner = self._inline(node.children, table=table, line_start=False, in_link=in_link)
                # Delimiters next to whitespace (or to nested tildes/asterisks) would not render as emphasis
                # and could form other constructs at a line start: keep the content as plain text instead.
                if (
                    inner
                    and not inner[0].isspace()
                    and not inner[-1].isspace()
                    and inner[0] not in "*~"
                    and inner[-1] not in "*~"
                ):
                    segments.append((False, f"{mark}{inner}{mark}"))
                else:
                    self._collect(node.children, segments, table=table, in_link=in_link)
            elif kind == "link":
                raw_href = str(node.attrs.get("href", ""))
                href = allowed_href(raw_href, self.allowed)
                if href is None:
                    self._collect(node.children, segments, table=table, in_link=in_link)
                    text(" ")
                    segments.append((False, _removed(raw_href)))
                else:
                    label = " ".join(self._inline(node.children, table=table, line_start=False, in_link=True).split())
                    segments.append((False, f"[{label or _escape(href)}]({href})"))
            elif kind == "image":
                alt = " ".join(node.content.split())[:40]
                text(f"(image removed: {alt})" if alt else "(image removed)")
            elif kind == "html_inline":
                if not node.content.startswith("<!--"):
                    text(node.content)  # escaped as text; comments are dropped
            else:
                text(node.content)

    def _text(self, content: str, *, line_start: bool, in_link: bool = False) -> str:
        if line_start:
            content = content.lstrip(" \t")
        pieces: list[str] = []
        pos = 0
        for match in _URL_RE.finditer(content):
            url = _trim_url(match.group(0))
            if not url:
                continue
            pieces.append(_escape(_neutralise_refs(content[pos : match.start()])))
            pieces.append(self._url(url, in_link=in_link))
            pos = match.start() + len(url)
        pieces.append(_escape(_neutralise_refs(content[pos:])))
        text = _join(pieces)
        return _escape_line_start(text) if line_start else text

    def _url(self, url: str, *, in_link: bool) -> str:
        absolute = url if "://" in url else "https://" + url
        href = allowed_href(absolute, self.allowed)
        if href is None:
            return _removed(absolute)
        text = _escape(_neutralise_refs(url))
        return text if in_link else f"[{text}]({href})"


def _bounded(text: str, max_len: int, render: Callable[[str], str], suffix: str) -> str:
    """Render ``text`` within ``max_len`` characters by shortening the input, never the rendered output."""
    max_len = max(max_len, 1)
    if len(text) <= max_len:
        rendered = render(text)
        if len(rendered) <= max_len:
            return rendered
    budget = min(len(text), max_len) - len(suffix)
    for _ in range(8):
        candidate = text[: max(budget, 0)].rstrip()
        rendered = render(candidate) if candidate else ""
        rendered = f"{rendered}{suffix}" if rendered else suffix.strip()
        if len(rendered) <= max_len:
            return rendered
        budget = int(len(candidate) * max_len / len(rendered)) - len(suffix) - 1
    return suffix.strip()[:max_len]


def sanitize_markdown(
    text: str | None,
    *,
    allowed_link_hosts: frozenset[str] = DEFAULT_LINK_HOSTS,
    max_len: int = 4000,
) -> str:
    """Sanitise free text written by an LLM before it is published to GitHub (block-level markdown)."""
    if not text:
        return ""
    return _bounded(_prepare(text), max_len, _Emitter(allowed_link_hosts).document, "\n\n" + TRUNCATED)


def sanitize_inline(
    text: str | None,
    *,
    max_len: int = 200,
    allowed_link_hosts: frozenset[str] = DEFAULT_LINK_HOSTS,
) -> str:
    """Single-line variant for titles, list items and table cells (pipes are always escaped)."""
    if not text:
        return ""
    flat = " ".join(_prepare(text).split())
    return _bounded(flat, max_len, _Emitter(allowed_link_hosts, context_free=True).line, "…")
