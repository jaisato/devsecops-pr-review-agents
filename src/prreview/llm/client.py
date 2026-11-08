"""LLM client abstraction used by every agent node.

``LangChainLLM`` talks to real providers (Langfuse callbacks propagate automatically via
LangChain's context variables); ``ScriptedLLM`` is a deterministic stand-in for tests and
offline evaluation.
"""

from __future__ import annotations

import asyncio
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, TypeVar

import httpx
from langchain_core.exceptions import ModelError, ModelRefusalError
from langchain_core.messages import HumanMessage, SystemMessage
from pydantic import BaseModel, ValidationError

from prreview.config import Settings
from prreview.guardrails.redact import redact_text
from prreview.llm.factory import make_chat_model, structured_method
from prreview.logging import get_logger

T = TypeVar("T", bound=BaseModel)
Tier = Literal["fast", "strong"]

log = get_logger(__name__)


class LLMError(RuntimeError):
    pass


class LLMOutputError(LLMError):
    pass


class BudgetExceededError(LLMError):
    pass


class LLMUnavailableError(LLMError):
    """The provider did not answer: rate limit, server error, network failure or timeout."""


# Provider SDK base exceptions. Only modules that are already imported can have raised them.
_PROVIDER_ERRORS = (
    ("google.genai.errors", "APIError"),
    ("langchain_google_genai.chat_models", "ChatGoogleGenerativeAIError"),
    ("google.api_core.exceptions", "GoogleAPIError"),
    ("google.auth.exceptions", "TransportError"),
    ("openai", "APIError"),
    ("anthropic", "APIError"),
)


def _provider_error_types() -> tuple[type[BaseException], ...]:
    found: list[type[BaseException]] = [ModelError, httpx.HTTPError, TimeoutError, ConnectionError]
    for module_name, attribute in _PROVIDER_ERRORS:
        candidate = getattr(sys.modules.get(module_name), attribute, None)
        if isinstance(candidate, type) and issubclass(candidate, BaseException):
            found.append(candidate)
    return tuple(found)


def translate_provider_error(task: str, exc: Exception) -> LLMError | None:
    """Map a failure of the model call onto the ``LLMError`` contract the nodes degrade on.

    Returns None for anything else (configuration and programming errors), which must propagate.
    """
    if isinstance(exc, ModelRefusalError):
        return LLMOutputError(f"{task}: the model refused to answer")
    if isinstance(exc, _provider_error_types()):
        return LLMUnavailableError(f"{task}: provider unavailable ({exc.__class__.__name__})")
    return None


@dataclass
class Usage:
    model: str
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    latency_s: float = 0.0


@dataclass
class CostMeter:
    """Per-review accounting with a hard cap to bound the blast radius of abuse."""

    max_cost_usd: float = 1.0
    calls: list[tuple[str, Usage]] = field(default_factory=list)

    @property
    def total_cost(self) -> float:
        return round(sum(u.cost_usd for _, u in self.calls), 6)

    @property
    def total_tokens(self) -> tuple[int, int]:
        return (
            sum(u.input_tokens for _, u in self.calls),
            sum(u.output_tokens for _, u in self.calls),
        )

    def check(self) -> None:
        if self.total_cost >= self.max_cost_usd:
            raise BudgetExceededError(
                f"per-review LLM budget exhausted ({self.total_cost:.4f} USD >= {self.max_cost_usd} USD)"
            )

    def record(self, task: str, usage: Usage) -> None:
        self.calls.append((task, usage))

    def by_task(self) -> dict[str, dict[str, float]]:
        out: dict[str, dict[str, float]] = {}
        for task, usage in self.calls:
            row = out.setdefault(task, {"calls": 0, "input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0})
            row["calls"] += 1
            row["input_tokens"] += usage.input_tokens
            row["output_tokens"] += usage.output_tokens
            row["cost_usd"] = round(row["cost_usd"] + usage.cost_usd, 6)
        return out


def _total_usage(attempts: list[Usage]) -> Usage:
    """What a call cost overall: a retried answer pays for every attempt."""
    return Usage(
        model=attempts[-1].model,
        input_tokens=sum(u.input_tokens for u in attempts),
        output_tokens=sum(u.output_tokens for u in attempts),
        cost_usd=round(sum(u.cost_usd for u in attempts), 6),
        latency_s=sum(u.latency_s for u in attempts),
    )


@dataclass
class LLMResult[T]:
    value: T
    usage: Usage


class LLMClient(Protocol):
    meter: CostMeter

    async def structured(
        self,
        *,
        task: str,
        tier: Tier,
        system: str,
        user: str,
        schema: type[T],
        metadata: dict[str, Any] | None = None,
    ) -> LLMResult[T]: ...


def price(settings: Settings, model: str, input_tokens: int, output_tokens: int) -> float:
    table = settings.llm_prices.get(model)
    if table is None:
        return 0.0
    return (input_tokens * table["input_per_mtok"] + output_tokens * table["output_per_mtok"]) / 1_000_000


class LangChainLLM:
    def __init__(self, settings: Settings, meter: CostMeter | None = None) -> None:
        self.settings = settings
        self.meter = meter or CostMeter()
        self._models: dict[Tier, Any] = {}

    def _model_name(self, tier: Tier) -> str:
        return self.settings.llm_fast_model if tier == "fast" else self.settings.llm_strong_model

    def _runnable(self, tier: Tier, schema: type[BaseModel]) -> Any:
        settings = self.settings
        primary = make_chat_model(settings.llm_provider, self._model_name(tier), settings)
        runnable = primary.with_structured_output(
            schema, method=structured_method(settings.llm_provider, settings.llm_structured_method), include_raw=True
        )
        if settings.llm_fallback_provider and settings.llm_fallback_model:
            fallback = make_chat_model(
                settings.llm_fallback_provider, settings.llm_fallback_model, settings
            ).with_structured_output(schema, method=structured_method(settings.llm_fallback_provider), include_raw=True)
            runnable = runnable.with_fallbacks([fallback])
        return runnable

    async def structured(
        self,
        *,
        task: str,
        tier: Tier,
        system: str,
        user: str,
        schema: type[T],
        metadata: dict[str, Any] | None = None,
    ) -> LLMResult[T]:
        self.meter.check()
        runnable = self._runnable(tier, schema)
        # Last line of defence: nothing secret-shaped is sent to the provider.
        messages = [SystemMessage(content=redact_text(system)), HumanMessage(content=redact_text(user))]
        config = {"run_name": task, "metadata": {"task": task, **(metadata or {})}, "tags": [task, tier]}
        last_error: Exception | None = None
        attempts: list[Usage] = []
        for attempt in range(2):
            started = time.perf_counter()
            try:
                result = await runnable.ainvoke(messages, config=config)
            except Exception as exc:
                translated = translate_provider_error(task, exc)
                if translated is None:
                    raise
                # A failed call is still a call: keep it in the per-review accounting (no tokens are reported).
                self.meter.record(task, Usage(model=self._model_name(tier), latency_s=time.perf_counter() - started))
                log.warning("llm_call_failed", task=task, attempt=attempt, error=exc.__class__.__name__)
                raise translated from exc
            usage = self._usage(result.get("raw"), tier, time.perf_counter() - started)
            self.meter.record(task, usage)
            attempts.append(usage)
            parsed = result.get("parsed")
            last_error = result.get("parsing_error")
            if parsed is not None and last_error is None:
                try:
                    value = parsed if isinstance(parsed, schema) else schema.model_validate(parsed)
                except ValidationError as exc:
                    last_error = exc
                else:
                    return LLMResult(value=value, usage=_total_usage(attempts))
            log.warning("llm_parse_failed", task=task, attempt=attempt, error=str(last_error)[:300])
            messages = [
                *messages,
                HumanMessage(
                    content="Your previous answer did not match the JSON schema. Return only valid JSON for the schema."
                ),
            ]
        raise LLMOutputError(f"{task}: structured output failed: {last_error}")

    def _usage(self, raw: Any, tier: Tier, latency: float) -> Usage:
        model = self._model_name(tier)
        meta = getattr(raw, "usage_metadata", None) or {}
        response_meta = getattr(raw, "response_metadata", None) or {}
        model = response_meta.get("model_name", model) or model
        input_tokens = int(meta.get("input_tokens", 0))
        output_tokens = int(meta.get("output_tokens", 0))
        return Usage(
            model=model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cost_usd=price(self.settings, model, input_tokens, output_tokens),
            latency_s=latency,
        )


Responder = Callable[[str, str, type[BaseModel]], BaseModel | dict[str, Any]]


class ScriptedLLM:
    """Deterministic LLM double: per-task queues of responses or responder callables."""

    def __init__(
        self,
        responses: dict[str, list[BaseModel | dict[str, Any] | Responder] | Responder] | None = None,
        *,
        default: Responder | None = None,
        meter: CostMeter | None = None,
        tokens_per_call: tuple[int, int] = (1000, 200),
    ) -> None:
        self.responses = responses or {}
        self.default = default
        self.meter = meter or CostMeter()
        self.calls: list[dict[str, Any]] = []
        self.tokens_per_call = tokens_per_call
        self._lock = asyncio.Lock()

    async def structured(
        self,
        *,
        task: str,
        tier: Tier,
        system: str,
        user: str,
        schema: type[T],
        metadata: dict[str, Any] | None = None,
    ) -> LLMResult[T]:
        self.meter.check()
        async with self._lock:
            self.calls.append({"task": task, "tier": tier, "system": system, "user": user, "metadata": metadata})
            entry = self.responses.get(task)
            if isinstance(entry, list):
                if not entry:
                    raise LLMOutputError(f"no scripted response left for {task}")
                item = entry.pop(0)
            elif entry is not None:
                item = entry
            elif self.default is not None:
                item = self.default
            else:
                raise LLMOutputError(f"no scripted response for {task}")
        try:
            value = item(system, user, schema) if callable(item) and not isinstance(item, BaseModel) else item
        except LLMError:
            raise
        except Exception as exc:
            # Same contract as LangChainLLM: a scripted provider failure surfaces as an LLMError.
            translated = translate_provider_error(task, exc)
            if translated is None:
                raise
            self.meter.record(task, Usage(model=f"scripted-{tier}"))
            raise translated from exc
        try:
            parsed = (
                value
                if isinstance(value, schema)
                else schema.model_validate(value.model_dump() if isinstance(value, BaseModel) else value)
            )
        except ValidationError as exc:
            raise LLMOutputError(f"{task}: scripted response invalid: {exc}") from exc
        usage = Usage(
            model=f"scripted-{tier}", input_tokens=self.tokens_per_call[0], output_tokens=self.tokens_per_call[1]
        )
        self.meter.record(task, usage)
        return LLMResult(value=parsed, usage=usage)
