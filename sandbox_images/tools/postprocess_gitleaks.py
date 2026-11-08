"""Redact gitleaks findings inside the sandbox and flag placeholders (values never leave)."""

import json
import re
import sys

PLACEHOLDER = re.compile(
    r"example|changeme|change_me|placeholder|dummy|sample|fake|test|your[_-]|xxxx|\*\*\*|<[^>]+>|\$\{|\{\{|redacted|secret123|password123",
    re.IGNORECASE,
)


def is_placeholder(value: str) -> bool:
    return len(value) < 8 or len(set(value)) <= 3 or bool(PLACEHOLDER.search(value))


def main() -> int:
    report_path, root = sys.argv[1], sys.argv[2].rstrip("/") + "/"
    try:
        with open(report_path, encoding="utf-8") as handle:
            items = json.load(handle) or []
    except (OSError, ValueError):
        items = []
    out = []
    for item in items:
        secret = str(item.get("Secret", ""))
        placeholder = is_placeholder(secret)
        match = str(item.get("Match", ""))
        if secret:
            match = match.replace(secret, "[REDACTED]")
        out.append(
            {
                "RuleID": item.get("RuleID"),
                "Description": item.get("Description"),
                "File": str(item.get("File", "")).removeprefix(root),
                "StartLine": item.get("StartLine"),
                "EndLine": item.get("EndLine"),
                "Entropy": item.get("Entropy"),
                "Match": match[:300],
                "Secret": f"[REDACTED len={len(secret)}]",
                "Placeholder": placeholder,
                "Verified": not placeholder,
            }
        )
    json.dump(out, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
