"""Provider-agnostic chat model factory (Gemini by default).

We deliberately avoid ``langchain.chat_models.init_chat_model`` to keep the dependency
surface small; adding a provider is one ``case`` branch plus an optional extra.
"""

from __future__ import annotations

from typing import Any

from langchain_core.language_models import BaseChatModel

from prreview.config import LLMProvider, Settings


class ProviderNotConfiguredError(RuntimeError):
    pass


def make_chat_model(provider: LLMProvider, model: str, settings: Settings) -> BaseChatModel:
    common: dict[str, Any] = {
        "temperature": settings.llm_temperature,
        "max_retries": settings.llm_max_retries,
        "timeout": settings.llm_timeout_s,
    }
    match provider:
        case "google_genai":
            from langchain_google_genai import ChatGoogleGenerativeAI

            if settings.google_api_key is None:
                raise ProviderNotConfiguredError("PRREVIEW_GOOGLE_API_KEY is not set")
            return ChatGoogleGenerativeAI(
                model=model,
                google_api_key=settings.google_api_key,
                **common,
            )
        case "google_vertexai":
            from langchain_google_genai import ChatGoogleGenerativeAI

            if not settings.vertex_project:
                raise ProviderNotConfiguredError("PRREVIEW_VERTEX_PROJECT is not set")
            # Vertex AI keeps processing in the configured EU region (GDPR data residency).
            return ChatGoogleGenerativeAI(
                model=model,
                vertexai=True,
                project=settings.vertex_project,
                location=settings.vertex_location,
                **common,
            )
        case "openai":
            try:
                from langchain_openai import ChatOpenAI  # type: ignore[import-not-found]
            except ImportError as exc:  # pragma: no cover - optional extra
                raise ProviderNotConfiguredError("install the 'openai' extra") from exc
            if settings.openai_api_key is None:
                raise ProviderNotConfiguredError("PRREVIEW_OPENAI_API_KEY is not set")
            return ChatOpenAI(model=model, api_key=settings.openai_api_key, base_url=settings.openai_base_url, **common)
        case "anthropic":
            try:
                from langchain_anthropic import ChatAnthropic  # type: ignore[import-not-found]
            except ImportError as exc:  # pragma: no cover - optional extra
                raise ProviderNotConfiguredError("install the 'anthropic' extra") from exc
            if settings.anthropic_api_key is None:
                raise ProviderNotConfiguredError("PRREVIEW_ANTHROPIC_API_KEY is not set")
            return ChatAnthropic(model_name=model, api_key=settings.anthropic_api_key, **common)
        case "fake":
            raise ProviderNotConfiguredError("the fake provider is wired through ScriptedLLM")
        case "none":
            raise ProviderNotConfiguredError("the LLM is disabled (PRREVIEW_LLM_PROVIDER=none)")
    raise ProviderNotConfiguredError(f"unknown provider {provider}")


def structured_method(provider: LLMProvider, override: str | None = None) -> str:
    if override:
        return override
    return "function_calling" if provider == "anthropic" else "json_schema"
