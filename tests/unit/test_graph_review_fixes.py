"""Regression tests for the PR #1 review findings on the graph nodes and the LLM layer (unit level)."""

from __future__ import annotations

import asyncio

import httpx
import pytest
from langchain_core.exceptions import ModelRefusalError
from langchain_core.messages import AIMessage
from langchain_google_genai.chat_models import ChatGoogleGenerativeAIError, GoogleRateLimitError
from pydantic import SecretStr

from prreview.graph.nodes._common import DeadlineLLM
from prreview.llm.client import CostMeter, LangChainLLM, LLMOutputError, LLMUnavailableError, ScriptedLLM
from prreview.llm.factory import ProviderNotConfiguredError
from prreview.llm.schemas import ReviewSummary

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
