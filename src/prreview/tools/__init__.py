"""Static-analysis tool output parsers (Bandit, Opengrep, Gitleaks) and worker-side scanners."""

from __future__ import annotations

from prreview.domain.models import Finding
from prreview.logging import get_logger
from prreview.sandbox.protocol import ToolOutput
from prreview.tools.bandit import parse_bandit
from prreview.tools.gitleaks import parse_gitleaks
from prreview.tools.opengrep import parse_opengrep

log = get_logger(__name__)

PARSERS = {
    "bandit": parse_bandit,
    "opengrep": parse_opengrep,
    "gitleaks": parse_gitleaks,
}


def parse_tool_outputs(outputs: dict[str, ToolOutput]) -> tuple[list[Finding], list[str]]:
    """Parse every tool's raw output; a broken tool degrades to a recorded error."""
    findings: list[Finding] = []
    errors: list[str] = []
    for tool, output in outputs.items():
        parser = PARSERS.get(tool)
        if parser is None:
            continue
        if output.error:
            errors.append(f"{tool}: {output.error}")
            continue
        try:
            findings.extend(parser(output.stdout))
        except (ValueError, KeyError, TypeError) as exc:
            log.warning("tool_output_unparseable", tool=tool, error=str(exc))
            errors.append(f"{tool}: unparseable output ({exc.__class__.__name__})")
    return findings, errors


__all__ = ["PARSERS", "parse_bandit", "parse_gitleaks", "parse_opengrep", "parse_tool_outputs"]
