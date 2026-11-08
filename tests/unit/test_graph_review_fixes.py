"""Regression tests for the PR #1 review findings on the graph nodes and the LLM layer (unit level)."""

from __future__ import annotations

import asyncio
import re
from types import SimpleNamespace

import httpx
import pytest
from githubkit.exception import RequestFailed
from githubkit.response import Response
from langchain_core.exceptions import ModelRefusalError
from langchain_core.messages import AIMessage
from langchain_google_genai.chat_models import ChatGoogleGenerativeAIError, GoogleRateLimitError
from langgraph.store.memory import InMemoryStore
from pydantic import SecretStr

from prreview.domain.models import (
    ChangedFile,
    Evidence,
    EvidenceKind,
    FileStatus,
    Finding,
    FindingSource,
    Language,
    Location,
    Severity,
)
from prreview.graph.nodes._common import DeadlineLLM
from prreview.graph.nodes.evidence_gate import apply_evidence_policy, decide
from prreview.graph.nodes.security_review import _suppressed, convert_finding, file_view, plan_groups
from prreview.graph.nodes.synthesizer import _http_status
from prreview.llm.client import CostMeter, LangChainLLM, LLMOutputError, LLMUnavailableError, ScriptedLLM
from prreview.llm.factory import ProviderNotConfiguredError
from prreview.llm.schemas import LLMFinding, ReviewSummary
from prreview.repo_config import RepoConfig, parse_repo_config

# --------------------------------------------------------------------------- gr1: provider errors


class FakeRunnable:
    """Stands in for the structured-output runnable: each call returns or raises the next outcome."""

    def __init__(self, *outcomes: object) -> None:
        self.outcomes = list(outcomes)

    async def ainvoke(self, messages: object, config: object = None) -> object:
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


def _llm(settings, runnable: FakeRunnable) -> LangChainLLM:
    llm = LangChainLLM(settings.model_copy(update={"llm_provider": "google_genai", "google_api_key": SecretStr("k")}))
    llm._runnable = lambda tier, schema: runnable  # type: ignore[method-assign]
    return llm


async def _summary(llm) -> object:
    return await llm.structured(task="summary", tier="fast", system="s", user="u", schema=ReviewSummary)


@pytest.mark.parametrize(
    "error",
    [
        GoogleRateLimitError("Error calling model 'gemini-3.8-flash' (RESOURCE_EXHAUSTED): 429"),
        ChatGoogleGenerativeAIError("Error calling model 'gemini-3.8-flash' (UNAVAILABLE): 503"),
        httpx.ConnectTimeout("connect timed out"),
        httpx.ReadError("connection reset"),
        TimeoutError(),
        ConnectionResetError("reset by peer"),
    ],
)
async def test_provider_and_transport_failures_become_llm_unavailable(settings, error):
    llm = _llm(settings, FakeRunnable(error))
    with pytest.raises(LLMUnavailableError) as info:
        await _summary(llm)
    assert info.value.__cause__ is error
    # The failed call stays in the per-review accounting.
    assert [(task, usage.input_tokens) for task, usage in llm.meter.calls] == [("summary", 0)]


async def test_configuration_and_programming_errors_are_not_masked(settings):
    unconfigured = LangChainLLM(settings.model_copy(update={"llm_provider": "google_genai", "google_api_key": None}))
    with pytest.raises(ProviderNotConfiguredError):
        await _summary(unconfigured)
    with pytest.raises(KeyError):
        await _summary(_llm(settings, FakeRunnable(KeyError("bug"))))


async def test_refusal_is_an_output_error(settings):
    with pytest.raises(LLMOutputError):
        await _summary(_llm(settings, FakeRunnable(ModelRefusalError())))


async def test_answer_that_fails_schema_validation_is_retried(settings):
    raw = AIMessage(content="{}", usage_metadata={"input_tokens": 10, "output_tokens": 5, "total_tokens": 15})
    llm = _llm(
        settings,
        FakeRunnable(
            {"raw": raw, "parsed": {"summary": "x", "highlights": "not a list"}, "parsing_error": None},
            {"raw": raw, "parsed": {"summary": "ok"}, "parsing_error": None},
        ),
    )
    result = await _summary(llm)
    assert result.value.summary == "ok"  # type: ignore[attr-defined]
    assert len(llm.meter.calls) == 2
    # The caller is told what the retry really cost: both paid attempts, the same as the meter.
    assert (result.usage.input_tokens, result.usage.output_tokens) == (20, 10)
    assert result.usage.cost_usd == llm.meter.total_cost


async def test_scripted_llm_follows_the_same_error_contract():
    def rate_limited(system: str, user: str, schema: type) -> ReviewSummary:
        raise GoogleRateLimitError("429")

    def bug(system: str, user: str, schema: type) -> ReviewSummary:
        raise ZeroDivisionError

    with pytest.raises(LLMUnavailableError):
        await _summary(ScriptedLLM({"summary": rate_limited}))
    with pytest.raises(ZeroDivisionError):
        await _summary(ScriptedLLM({"summary": bug}))


async def test_llm_calls_give_up_before_the_node_deadline():
    class Hanging:
        meter = CostMeter()

        async def structured(self, **_: object) -> object:
            await asyncio.sleep(30)
            raise AssertionError("unreachable")

    loop = asyncio.get_running_loop()
    started = loop.time()
    with pytest.raises(LLMUnavailableError):
        await _summary(DeadlineLLM(Hanging(), loop.time() + 0.05))  # type: ignore[arg-type]
    assert loop.time() - started < 5


# --------------------------------------------------------------------------- gr2: long files

CONTEXT_LINES = re.compile(r"^>\s*(\d+) \|", re.MULTILINE)


def _state(files: dict[str, tuple[str, list[int]]]) -> dict:
    return {
        "changed_files": [
            ChangedFile(path=p, status=FileStatus.ADDED, language=Language.PYTHON, added_lines=lines)
            for p, (_, lines) in files.items()
        ],
        "head_contents": {p: content for p, (content, _) in files.items()},
    }


def _shown(groups, files: dict[str, tuple[str, list[int]]]) -> set[int]:
    shown: set[int] = set()
    for group in groups:
        for path in group.paths:
            content, added = files[path]
            view = file_view(
                {
                    "path": path,
                    "language": "python",
                    "content": content,
                    "added_lines": added,
                    "focus_lines": group.focus.get(path, added),
                }
            )
            shown |= {int(n) for n in CONTEXT_LINES.findall(view)}
    return shown


def test_every_changed_line_of_a_long_added_file_reaches_the_agent():
    content = "".join(f"value_{i} = {i}\n" for i in range(1, 700)) + "os.system(user_input)\n"
    files = {"big.py": (content, list(range(1, 701)))}
    groups, skipped = plan_groups(_state(files), max_groups=8)  # type: ignore[arg-type]
    assert [g.focus["big.py"][0] for g in groups] == [1, 393] and skipped == []
    assert _shown(groups, files) == set(range(1, 701))
    assert "[slice: changed lines 393-700;" in file_view(
        {"path": "big.py", "language": "python", "content": content, "added_lines": files["big.py"][1]}
        | {"focus_lines": groups[1].focus["big.py"]}
    )


def test_scattered_changes_in_a_large_file_are_all_reviewed():
    content = "".join(f"line_{i} = {i}\n" for i in range(1, 2001))
    changed = list(range(13, 2001, 25))  # 80 scattered changed lines
    files = {"large.py": (content, changed)}
    groups, skipped = plan_groups(_state(files), max_groups=8)  # type: ignore[arg-type]
    assert len(groups) > 1 and skipped == []
    assert _shown(groups, files) >= set(changed)


def test_slices_over_the_group_limit_are_named():
    content = "".join(f"value_{i} = {i}\n" for i in range(1, 701))
    small = "x = 1\n"
    files = {"big.py": (content, list(range(1, 701))), "small.py": (small, [1])}
    groups, skipped = plan_groups(_state(files), max_groups=1)  # type: ignore[arg-type]
    assert len(groups) == 1
    assert skipped == ["big.py, changed lines 393-700", "small.py, all changed lines"]


# --------------------------------------------------------------------------- gr4: snapped findings


def _raw(**kw: object) -> LLMFinding:
    fields: dict[str, object] = {
        "path": "a.py",
        "line": 6,
        "title": "SQL injection",
        "category": "sql_injection",
        "cwe": "CWE-89",
        "severity": "high",
        "confidence": 0.9,
        "description": "d",
        "exploit_scenario": "e",
        "remediation": "r",
        "suggested_fix": "    safe()",
        "testable": False,
    }
    fields.update(kw)
    return LLMFinding.model_validate(fields)


def test_suggestion_is_dropped_when_the_finding_is_moved_to_another_line():
    files = {"a.py": {"content": "".join(f"l{i}\n" for i in range(1, 21)), "added_lines": [10, 11], "symbols": []}}
    moved, _ = convert_finding(_raw(line=8, end_line=9), files, {})
    assert moved is not None and moved.location.start_line == 10
    assert moved.suggestion is None and moved.location.end_line is None
    kept, _ = convert_finding(_raw(line=10, end_line=11), files, {})
    assert kept is not None and kept.suggestion == "    safe()" and kept.location.end_line == 11


# --------------------------------------------------------------------------- gr6: REQUEST_CHANGES


def _finding(**kw: object) -> Finding:
    fields: dict[str, object] = {
        "id": "llm:1",
        "source": FindingSource.LLM,
        "tool": "security-agent",
        "title": "SQL injection",
        "description": "d",
        "severity": Severity.CRITICAL,
        "confidence": 0.7,
        "cwe": ["CWE-89"],
        "location": Location(path="a.py", start_line=5),
        "fingerprint": "fp",
    }
    fields.update(kw)
    return Finding.model_validate(fields)


def test_llm_only_critical_downgraded_to_high_does_not_request_changes():
    final, decision = apply_evidence_policy(
        static=[],
        llm=[_finding()],
        static_verdicts={},
        hypotheses=[],
        tests=[],
        test_verdicts={},
        base_results={},
        suppressed_fingerprints=set(),
        config=parse_repo_config("review:\n  request_changes_on: high\n"),
    )
    assert final[0].severity is Severity.HIGH and final[0].needs_verification
    assert decision.event.value == "COMMENT" and not decision.needs_approval


def test_disputed_deterministic_finding_does_not_request_changes():
    secret = _finding(
        id="sast:gitleaks:1",
        source=FindingSource.SECRETS,
        tool="gitleaks",
        cwe=["CWE-798"],
        evidence=[Evidence(kind=EvidenceKind.SECRET_VERIFIED, detail="github-pat")],
        needs_verification=True,
    )
    decision = decide([secret], RepoConfig())
    # Still critical (failing check, human approval), but not a blocking review until someone verifies it.
    assert decision.event.value == "COMMENT"
    assert decision.conclusion.value == "failure" and decision.needs_approval
    undisputed = decide([secret.model_copy(update={"needs_verification": False})], RepoConfig())
    assert undisputed.event.value == "REQUEST_CHANGES"


# --------------------------------------------------------------------------- gr9: 422 detection


def _request_failed(status: int) -> RequestFailed:
    request = httpx.Request("POST", "https://api.github.com/repos/acme/shop/pulls/7/reviews")
    return RequestFailed(Response(httpx.Response(status, request=request), dict))  # type: ignore[arg-type]


def test_http_status_of_github_errors():
    assert _http_status(_request_failed(422)) == 422
    wrapped = RuntimeError("wrapped")
    wrapped.__cause__ = _request_failed(502)
    assert _http_status(wrapped) == 502
    assert _http_status(TimeoutError()) is None


# --------------------------------------------------------------------------- gr10: dismissed hints


async def test_dismissed_hint_uses_stored_details_and_skips_bare_fingerprints():
    store = InMemoryStore()
    await store.aput(("suppressions", "42"), "a" * 20, {"fingerprint": "a" * 20, "by": "m", "pr": 1})
    await store.aput(
        ("suppressions", "42"),
        "b" * 20,
        {"fingerprint": "b" * 20, "by": "m", "pr": 1, "title": "SQL injection", "path": "app/db.py", "cwe": ["CWE-89"]},
    )
    hints = await _suppressed(SimpleNamespace(store=store), 42)  # type: ignore[arg-type]
    assert hints == ["SQL injection (app/db.py, CWE-89)"]
