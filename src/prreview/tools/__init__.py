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
# Exit statuses meaning "scan completed" (bandit and opengrep exit 1 when they report results).
SUCCESS_EXIT_CODES: dict[str, frozenset[int]] = {
    "bandit": frozenset({0, 1}),
    "opengrep": frozenset({0, 1}),
    "gitleaks": frozenset({0}),
}


def parse_tool_outputs(outputs: dict[str, ToolOutput]) -> tuple[list[Finding], list[str]]:
    """Parse every tool's raw output, failing closed.

    A tool that timed out, crashed, exited with an unexpected status or returned an empty or unreadable
    report contributes an error (the review is then marked as partial), never an empty list of findings.
    """
    findings: list[Finding] = []
    errors: list[str] = []
    for tool, output in outputs.items():
        parser = PARSERS.get(tool)
        if parser is None:
            continue
        errors.extend(f"{tool}: {warning}" for warning in output.warnings)
        if output.error:
            errors.append(f"{tool}: {output.error}")
            continue
        if output.skipped:
            continue
        if output.exit_code not in SUCCESS_EXIT_CODES[tool]:
            log.warning("tool_failed", tool=tool, exit_code=output.exit_code)
            errors.append(f"{tool}: did not complete (exit status {output.exit_code})")
            continue
        if not output.stdout.strip():
            errors.append(f"{tool}: empty report")
            continue
        try:
            findings.extend(parser(output.stdout))
        except (ValueError, KeyError, TypeError) as exc:
            log.warning("tool_output_unparseable", tool=tool, error=str(exc))
            errors.append(f"{tool}: unparseable output ({exc.__class__.__name__})")
    return findings, errors


__all__ = ["PARSERS", "SUCCESS_EXIT_CODES", "parse_bandit", "parse_gitleaks", "parse_opengrep", "parse_tool_outputs"]
