"""Suppression fingerprints: dismissing one finding must not hide a different one."""

from __future__ import annotations

import json
from types import SimpleNamespace

from prreview.domain.models import Finding
from prreview.graph.nodes.evidence_gate import functional_bug_findings
from prreview.graph.state import TestVerdict
from prreview.tools.gitleaks import parse_gitleaks


def _leak(line: int, *, match: str = "[REDACTED]", rule: str = "generic-api-key", path: str = "app.py") -> Finding:
    report = [{"RuleID": rule, "File": path, "StartLine": line, "Match": match, "Description": "Secret"}]
    return parse_gitleaks(json.dumps(report))[0]


def test_secrets_that_redact_to_the_same_text_stay_distinct() -> None:
    assert _leak(3).fingerprint != _leak(9).fingerprint
    assert (
        _leak(3, match='password = "[REDACTED]"').fingerprint != _leak(9, match='password = "[REDACTED]"').fingerprint
    )


def test_different_rules_on_one_line_stay_distinct() -> None:
    assert _leak(3, rule="aws-access-token").fingerprint != _leak(3, rule="github-pat").fingerprint


def test_an_unredacted_snippet_still_survives_unrelated_edits() -> None:
    assert _leak(3, match="not a secret value").fingerprint == _leak(9, match="not a secret value").fingerprint


def test_the_same_redacted_occurrence_keeps_its_fingerprint() -> None:
    assert _leak(3).fingerprint == _leak(3).fingerprint


def _functional(symbol: str) -> Finding:
    test = SimpleNamespace(
        id=f"t-{symbol}", purpose=SimpleNamespace(value="functional"), target_symbol=f"module.py::{symbol}", path="t.py"
    )
    verdicts = {
        test.id: TestVerdict(test_id=test.id, test_path="t.py", verdict="product_bug", confidence=0.9, explanation="x")
    }
    return functional_bug_findings([test], verdicts, {})[0]


def test_regressions_in_different_functions_stay_distinct() -> None:
    assert _functional("foo").fingerprint != _functional("bar").fingerprint


def test_a_regression_keeps_its_fingerprint_across_runs() -> None:
    assert _functional("foo").fingerprint == _functional("foo").fingerprint
