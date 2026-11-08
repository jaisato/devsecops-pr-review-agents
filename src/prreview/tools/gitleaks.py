"""Gitleaks report parser.

The sandbox scanner driver (``sandbox_images/tools/static_scan.py``) has already replaced
every secret with a mask and added ``Verified``/``Placeholder`` flags, so secret values never
leave the sandbox.
"""

from __future__ import annotations

import json
import re

from prreview.domain.models import Evidence, EvidenceKind, Finding, FindingSource, Severity
from prreview.tools.common import make_static_finding

# Provider-specific rules: matches are structurally strong (prefix + checksum-like shape).
STRONG_RULES = re.compile(
    r"^(aws-access-token|github-(pat|fine-grained-pat|oauth|app-token|refresh-token)|gitlab-pat|"
    r"slack-(bot|user|app|legacy).*|stripe-access-token|private-key|gcp-api-key|openai-api-key|"
    r"anthropic-api-key|twilio-api-key|sendgrid-api-token|npm-access-token|pypi-upload-token|"
    r"shopify-.*|digitalocean-.*|hashicorp-tf-api-token|huggingface-access-token)$"
)
_TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|fixtures?|examples?|samples?|docs?)(/|$)|\.example$|\.sample$")


def parse_gitleaks(output: str) -> list[Finding]:
    """Raises ValueError or TypeError on an empty or malformed report: it is never a clean scan."""
    data = json.loads(output)
    if not isinstance(data, list):
        raise TypeError("gitleaks report is not a list")
    findings: list[Finding] = []
    for item in data:
        rule = str(item.get("RuleID", "generic"))
        path = str(item.get("File", ""))
        placeholder = bool(item.get("Placeholder", False))
        entropy = float(item.get("Entropy", 0.0) or 0.0)
        in_test_path = bool(_TEST_PATH.search(path))
        strong = bool(STRONG_RULES.match(rule))
        verified = (
            bool(item.get("Verified", False)) and strong and not placeholder and not in_test_path and entropy >= 3.0
        )
        if placeholder:
            severity = Severity.INFO
        elif verified:
            severity = Severity.CRITICAL
        elif in_test_path:
            severity = Severity.LOW
        else:
            severity = Severity.HIGH
        extra = (
            [
                Evidence(
                    kind=EvidenceKind.SECRET_VERIFIED,
                    detail=f"{rule}, entropy {entropy:.2f}, not a placeholder or fixture",
                    ref=rule,
                )
            ]
            if verified
            else []
        )
        finding = make_static_finding(
            tool="gitleaks",
            rule_id=rule,
            title=f"Hard-coded secret ({rule})",
            description=(
                f"{item.get('Description', 'Secret detected')}. The value is redacted. "
                "Rotate the credential and load it from a secret manager or environment variable."
            ),
            severity=severity,
            confidence_label="HIGH" if verified else "MEDIUM",
            cwes=["CWE-798"],
            path=path,
            start_line=int(item.get("StartLine", 1) or 1),
            end_line=int(item.get("EndLine", 0) or 0) or None,
            snippet=item.get("Match"),
            remediation="Remove the secret from the code and history, rotate it, and inject it at runtime.",
            source=FindingSource.SECRETS,
            extra_evidence=extra,
        )
        if not verified:
            finding.needs_verification = True
        findings.append(finding)
    return findings
