"""``/ai-review`` slash commands posted by maintainers on pull requests."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

CommandName = Literal["approve", "comment-only", "downgrade", "discard", "stop", "start", "dismiss", "rerun", "help"]

_ALIASES: dict[str, CommandName] = {
    "approve": "approve",
    "publish": "approve",
    "comment-only": "comment-only",
    "comment": "comment-only",
    "downgrade": "downgrade",
    "discard": "discard",
    "stop": "stop",
    "pause": "stop",
    "start": "start",
    "resume": "start",
    "dismiss": "dismiss",
    "rerun": "rerun",
    "help": "help",
}
_COMMAND_RE = re.compile(r"^\s*/ai-review\s+([a-z-]+)(?:\s+([A-Za-z0-9]{8,40}))?\s*(?:\n|$)", re.MULTILINE)

HELP = (
    "Available commands (maintainers with write access):\n"
    "- `/ai-review approve` - publish the pending review as proposed\n"
    "- `/ai-review comment-only` - publish without requesting changes\n"
    "- `/ai-review downgrade` - publish with critical findings downgraded to high\n"
    "- `/ai-review discard` - drop the pending review\n"
    "- `/ai-review dismiss <fingerprint>` - suppress a finding in future reviews of this repository\n"
    "- `/ai-review stop` / `/ai-review start` - pause or resume automated reviews for this repository\n"
    "- `/ai-review rerun` - review the latest commit again"
)


@dataclass(frozen=True)
class Command:
    name: CommandName
    argument: str | None = None


def parse_command(body: str | None) -> Command | None:
    if not body:
        return None
    match = _COMMAND_RE.search(body)
    if match is None:
        return None
    name = _ALIASES.get(match.group(1))
    if name is None:
        return Command("help")
    if name == "dismiss" and not match.group(2):
        return Command("help")
    return Command(name, match.group(2))


APPROVAL_ACTION = {
    "approve": "publish",
    "comment-only": "publish_comment",
    "downgrade": "downgrade",
    "discard": "discard",
}
CHECK_ACTION = {"publish": "publish", "publish_comment": "publish_comment", "discard": "discard"}
