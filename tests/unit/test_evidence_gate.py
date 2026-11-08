from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from prreview.domain.models import (
    Evidence,
    EvidenceKind,
    ExploitHypothesis,
    Finding,
    FindingSource,
    GeneratedTest,
    Language,
    Location,
    Severity,
    TestPurpose,
)
from prreview.graph.nodes.evidence_gate import apply_evidence_policy, critical_allowed, decide, merge_duplicates
from prreview.graph.state import TestVerdict
from prreview.repo_config import RepoConfig, RepoConfigError, parse_repo_config

evidence_kinds = st.sampled_from(list(EvidenceKind))


@st.composite
def findings(draw: st.DrawFn) -> Finding:
    kinds = draw(st.lists(evidence_kinds, max_size=3))
    return Finding(
        id=f"f-{draw(st.integers(0, 10_000))}",
        source=draw(st.sampled_from(list(FindingSource))),
        tool=draw(st.sampled_from(["bandit", "opengrep", "security-agent", "gitleaks", "osv"])),
        rule_id="r",
        title=draw(st.sampled_from(["SQL injection", "XSS", "Secret", "Race"])),
        description="d",
        severity=draw(st.sampled_from(list(Severity))),
        confidence=draw(st.floats(0, 1)),
        cwe=[draw(st.sampled_from(["CWE-89", "CWE-79", "CWE-798", "CWE-362"]))],
        location=Location(path=draw(st.sampled_from(["a.py", "b.ts"])), start_line=draw(st.integers(1, 40))),
        evidence=[Evidence(kind=k, detail="d") for k in kinds],
        needs_verification=draw(st.booleans()),
        fingerprint=f"fp-{draw(st.integers(0, 50))}",
    )


@settings(max_examples=300, deadline=None)
@given(
    static=st.lists(findings(), max_size=8),
    llm=st.lists(findings(), max_size=8),
    verdict=st.sampled_from([None, "true_positive", "false_positive", "uncertain"]),
    threshold=st.sampled_from(["critical", "high", "never"]),
)
def test_no_critical_without_deterministic_evidence(static, llm, verdict, threshold):
    verdicts = {f.id: {"verdict": verdict} for f in static} if verdict else {}
    config = RepoConfig.model_validate({"review": {"request_changes_on": threshold}})
    final, decision = apply_evidence_policy(
        static=static,
        llm=llm,
        static_verdicts=verdicts,
        hypotheses=[],
        tests=[],
        test_verdicts={},
        base_results={},
        suppressed_fingerprints=set(),
        config=config,
    )
    for f in final:
        if f.severity is Severity.CRITICAL:
            assert critical_allowed(f)
            assert f.has_deterministic_evidence
        if f.source is FindingSource.LLM and not f.related_ids:
            assert f.confidence >= 0.35
    assert decision.counts["critical"] == sum(1 for f in final if f.severity is Severity.CRITICAL)
    assert decision.needs_approval == (decision.counts["critical"] > 0 or decision.event.value == "REQUEST_CHANGES")
    if decision.event.value == "REQUEST_CHANGES":
        # A blocking review always rests on undisputed deterministic evidence at or above the threshold.
        assert threshold != "never"
        assert any(
            f.severity.at_least(Severity(threshold)) and f.has_deterministic_evidence and not f.needs_verification
            for f in final
        )


def _f(**kw) -> Finding:
    base = dict(
        id="x",
        source=FindingSource.LLM,
        tool="security-agent",
        title="SQL injection",
        description="d",
        severity=Severity.CRITICAL,
        confidence=0.9,
        cwe=["CWE-89"],
        location=Location(path="a.py", start_line=5),
        fingerprint="fp",
    )
    base.update(kw)
    return Finding(**base)


def _sca(id: str, line: int, dependency: str) -> Finding:
    location = Location(path="requirements.txt", start_line=line)
    return _f(id=id, source=FindingSource.SCA, tool="osv", cwe=["CWE-1395"], location=location, snippet=dependency)


def test_neighbouring_vulnerable_dependencies_are_kept_apart():
    merged = merge_duplicates([_sca("a", 3, "django==3.2.0"), _sca("b", 4, "requests==2.0.0")])
    assert sorted(f.snippet or "" for f in merged) == ["django==3.2.0", "requests==2.0.0"]


def test_advisories_for_one_dependency_are_still_merged():
    merged = merge_duplicates([_sca("a", 3, "django==3.2.0"), _sca("b", 3, "django==3.2.0")])
    assert len(merged) == 1
    assert merged[0].related_ids


def test_llm_only_critical_is_downgraded_and_flagged():
    final, decision = apply_evidence_policy(
        static=[],
        llm=[_f()],
        static_verdicts={},
        hypotheses=[],
        tests=[],
        test_verdicts={},
        base_results={},
        suppressed_fingerprints=set(),
        config=RepoConfig(),
    )
    assert final[0].severity is Severity.HIGH and final[0].needs_verification
    assert decision.event.value == "COMMENT" and not decision.needs_approval


def test_confirmed_high_confidence_sast_allows_critical_after_merge():
    static = _f(
        id="sast:bandit:1",
        source=FindingSource.SAST,
        tool="bandit",
        severity=Severity.HIGH,
        evidence=[Evidence(kind=EvidenceKind.SAST_HIGH_CONFIDENCE, detail="B608")],
        fingerprint="fp1",
    )
    llm = _f(
        id="llm:1",
        related_ids=["sast:bandit:1"],
        location=Location(path="a.py", start_line=6),
        evidence=[Evidence(kind=EvidenceKind.LLM_CONFIRMED_SAST, detail="ok", ref="sast:bandit:1")],
        fingerprint="fp2",
    )
    final, decision = apply_evidence_policy(
        static=[static],
        llm=[llm],
        static_verdicts={},
        hypotheses=[],
        tests=[],
        test_verdicts={},
        base_results={},
        suppressed_fingerprints=set(),
        config=RepoConfig(),
    )
    assert len(final) == 1 and final[0].severity is Severity.CRITICAL
    assert decision.event.value == "REQUEST_CHANGES" and decision.needs_approval


def test_poc_requires_assertion_failure_on_head_and_pass_on_base():
    llm = _f(id="llm:2", fingerprint="fp3")
    hyp = ExploitHypothesis(
        id="hyp:llm:2",
        finding_id="llm:2",
        path="a.py",
        symbol="f",
        cwe="CWE-89",
        attack="x",
        expected_secure_behavior="y",
    )
    test = GeneratedTest(
        id="t1",
        path="tests/ai_generated/test_ai_a_f.py",
        language=Language.PYTHON,
        framework="pytest",
        purpose=TestPurpose.POC,
        target_symbol="a.py::f",
        hypothesis_id="hyp:llm:2",
        content="...",
    )

    def run(verdict: TestVerdict, base: dict[str, str]):
        final, _ = apply_evidence_policy(
            static=[],
            llm=[llm],
            static_verdicts={},
            hypotheses=[hyp],
            tests=[test],
            test_verdicts={"t1": verdict},
            base_results=base,
            suppressed_fingerprints=set(),
            config=RepoConfig(),
        )
        return final[0]

    good = TestVerdict(
        test_id="t1", test_path=test.path, verdict="product_bug", confidence=0.72, failure_kinds=["assertion"]
    )
    finding = run(good, {"t1": "passed"})
    assert finding.severity is Severity.CRITICAL
    assert any(
        e.kind is EvidenceKind.POC_REPRODUCED and "passes on the base branch" in e.detail for e in finding.evidence
    )
    # Not enough: no base signal (even with high confidence), base also failing, or a non-assertion failure.
    confident = good.model_copy(update={"confidence": 0.99})
    assert run(confident, {}).severity is Severity.HIGH
    assert run(good, {"t1": "failed"}).severity is Severity.HIGH
    assert run(good.model_copy(update={"failure_kinds": ["other"]}), {"t1": "passed"}).severity is Severity.HIGH


def test_llm_false_positive_verdicts_cannot_delete_deterministic_findings():
    weak = _f(
        id="sast:og:1",
        source=FindingSource.SAST,
        tool="opengrep",
        severity=Severity.MEDIUM,
        confidence=0.3,
        evidence=[Evidence(kind=EvidenceKind.SAST, detail="r")],
        fingerprint="fpw",
    )
    strong = _f(
        id="sast:bandit:2",
        source=FindingSource.SAST,
        tool="bandit",
        severity=Severity.HIGH,
        confidence=0.9,
        location=Location(path="b.py", start_line=1),
        evidence=[Evidence(kind=EvidenceKind.SAST_HIGH_CONFIDENCE, detail="B608")],
        fingerprint="fps",
    )
    secret = _f(
        id="sast:gitleaks:3",
        source=FindingSource.SECRETS,
        tool="gitleaks",
        severity=Severity.CRITICAL,
        cwe=["CWE-798"],
        location=Location(path="c.py", start_line=2),
        evidence=[Evidence(kind=EvidenceKind.SECRET_VERIFIED, detail="github-pat")],
        fingerprint="fpsec",
    )
    verdicts = {f.id: {"verdict": "false_positive"} for f in (weak, strong, secret)}
    final, _ = apply_evidence_policy(
        static=[weak, strong, secret],
        llm=[],
        static_verdicts=verdicts,
        hypotheses=[],
        tests=[],
        test_verdicts={},
        base_results={},
        suppressed_fingerprints=set(),
        config=RepoConfig(),
    )
    by_id = {f.id: f for f in final}
    assert "sast:og:1" not in by_id
    assert by_id["sast:bandit:2"].severity is Severity.MEDIUM and by_id["sast:bandit:2"].needs_verification
    assert by_id["sast:gitleaks:3"].severity is Severity.CRITICAL and by_id["sast:gitleaks:3"].needs_verification
    # When the input tried to steer the reviewer, the model's dismissals are ignored altogether.
    final, _ = apply_evidence_policy(
        static=[weak],
        llm=[],
        static_verdicts=verdicts,
        hypotheses=[],
        tests=[],
        test_verdicts={},
        base_results={},
        suppressed_fingerprints=set(),
        config=RepoConfig(),
        distrust_llm=True,
    )
    assert [f.id for f in final] == ["sast:og:1"]


def test_suppression_applies_to_every_member_before_merging():
    static = _f(
        id="sast:bandit:9",
        source=FindingSource.SAST,
        tool="bandit",
        severity=Severity.HIGH,
        evidence=[Evidence(kind=EvidenceKind.SAST_HIGH_CONFIDENCE, detail="B608")],
        fingerprint="dismissed",
    )
    llm = _f(
        id="llm:9", related_ids=["sast:bandit:9"], location=Location(path="a.py", start_line=6), fingerprint="other"
    )
    final, _ = apply_evidence_policy(
        static=[static],
        llm=[llm],
        static_verdicts={},
        hypotheses=[],
        tests=[],
        test_verdicts={},
        base_results={},
        suppressed_fingerprints={"dismissed"},
        config=RepoConfig(),
    )
    assert all(EvidenceKind.SAST_HIGH_CONFIDENCE not in {e.kind for e in f.evidence} for f in final)
    assert all(f.severity is not Severity.CRITICAL for f in final)


def test_explicit_relation_to_an_unrelated_finding_does_not_merge():
    static = _f(
        id="sast:bandit:7",
        source=FindingSource.SAST,
        tool="bandit",
        severity=Severity.MEDIUM,
        cwe=["CWE-327"],
        location=Location(path="b.py", start_line=40),
        evidence=[Evidence(kind=EvidenceKind.SAST_HIGH_CONFIDENCE, detail="B303")],
        fingerprint="fp-md5",
    )
    llm = _f(
        id="llm:7",
        related_ids=["sast:bandit:7"],
        evidence=[Evidence(kind=EvidenceKind.LLM_CONFIRMED_SAST, detail="x", ref="sast:bandit:7")],
        fingerprint="fp-sqli",
    )
    final, _ = apply_evidence_policy(
        static=[static],
        llm=[llm],
        static_verdicts={},
        hypotheses=[],
        tests=[],
        test_verdicts={},
        base_results={},
        suppressed_fingerprints=set(),
        config=RepoConfig(),
    )
    by_id = {f.id: f for f in final}
    assert set(by_id) == {"sast:bandit:7", "llm:7"}
    assert by_id["llm:7"].severity is Severity.HIGH


def test_decide_honours_repo_thresholds():
    high = _f(
        severity=Severity.HIGH,
        source=FindingSource.SAST,
        confidence=0.9,
        evidence=[Evidence(kind=EvidenceKind.SAST_HIGH_CONFIDENCE, detail="B608")],
    )
    cfg = parse_repo_config("review:\n  request_changes_on: high\n")
    decision = decide([high], cfg)
    assert decision.event.value == "REQUEST_CHANGES" and decision.needs_approval
    # Approval can not be switched off from the repository configuration.
    with pytest.raises(RepoConfigError):
        parse_repo_config("hitl:\n  require_approval_for: []\n")
    assert decide([high], RepoConfig()).event.value == "COMMENT"
    assert decide([], RepoConfig()).conclusion.value == "success"
