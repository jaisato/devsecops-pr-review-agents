"""Versioned prompt registry. Versions are attached to every trace for reproducibility."""

from __future__ import annotations

from functools import cache
from typing import Any

from jinja2 import Environment, PackageLoader, StrictUndefined

from prreview.diff.lines import split_lines
from prreview.guardrails.spotlight import wrap_untrusted

PROMPT_VERSIONS: dict[str, str] = {
    "diff_triage": "2026-11-08.1",
    "security_review": "2026-11-08.1",
    "test_generation": "2026-11-08.1",
    "failure_classification": "2026-11-08.1",
    "summary": "2026-11-08.1",
}


def _untrusted(value: Any, label: str, nonce: str) -> str:
    return wrap_untrusted(label, str(value).strip("\n"), nonce)


@cache
def _env() -> Environment:
    # Prompts are plain text for an LLM, not HTML: autoescaping would corrupt code.
    env = Environment(  # noqa: S701  # nosec B701
        loader=PackageLoader("prreview.llm", "prompt_templates"),
        undefined=StrictUndefined,
        trim_blocks=False,
        lstrip_blocks=False,
        keep_trailing_newline=True,
    )
    # Anything derived from the pull request is rendered through this filter (or wrapped by the caller),
    # so it only ever reaches the model inside a nonce-delimited spotlight block.
    env.filters["untrusted"] = _untrusted
    return env


def render(name: str, part: str, **context: Any) -> str:
    return _env().get_template(f"{name}.{part}.j2").render(**context).strip()


def numbered(
    source: str,
    *,
    focus: set[int] | None = None,
    context: int = 8,
    max_lines: int = 400,
    start: int = 1,
    max_line_chars: int = 500,
) -> str:
    """Render code with line numbers (git numbering); for long files keep windows around focus lines.

    Very long lines (minified code) are cut for the prompt instead of excluding the whole file.
    """
    rows = [
        row if len(row) <= max_line_chars else f"{row[:max_line_chars]} …[{len(row) - max_line_chars} more characters]"
        for row in split_lines(source)
    ]
    total = len(rows)
    focus = focus or set()
    keep: set[int]
    if total <= max_lines or not focus:
        keep = set(range(start, start + min(total, max_lines)))
    else:
        keep = set()
        for line in sorted(focus):
            keep.update(range(max(start, line - context), min(start + total, line + context + 1)))
        if len(keep) > max_lines:
            keep = set(sorted(keep)[:max_lines])
    out: list[str] = []
    previous = None
    if keep and min(keep) > start:
        out.append("   ...")
    for number in sorted(keep):
        if previous is not None and number != previous + 1:
            out.append("   ...")
        marker = ">" if number in focus else " "
        out.append(f"{marker}{number:5d} | {rows[number - start]}")
        previous = number
    if total > 0 and max(keep, default=0) < start + total - 1:
        out.append("   ...")
    return "\n".join(out)
