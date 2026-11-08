"""Line numbering shared by every component that maps code to diff lines.

Git and GitHub end a line only at "\\n". ``str.splitlines()`` also breaks on "\\r", "\\x0b", "\\x0c",
"\\x1c"-"\\x1e", "\\x85", "\\u2028" and "\\u2029", so a pull request containing those characters would
be numbered differently by the reviewer than by GitHub (and could push its own lines out of review).
"""

from __future__ import annotations


def split_lines(text: str) -> list[str]:
    """Split like git: only on "\\n", dropping one trailing "\\r" per line and no empty line after a final newline."""
    if not text:
        return []
    lines = text.split("\n")
    if lines[-1] == "":
        lines.pop()
    return [line.removesuffix("\r") for line in lines]


def line_count(text: str) -> int:
    return len(split_lines(text))
