"""Process-wide settings loaded from the environment (12-factor).

Secrets are typed as ``SecretStr`` so they never leak into logs, traces or reprs.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

LLMProvider = Literal["google_genai", "google_vertexai", "openai", "anthropic", "fake"]


# USD per 1M tokens. Verify against the provider price list before publishing numbers.
DEFAULT_PRICES: dict[str, dict[str, float]] = {
    "gemini-3.8-flash": {"input_per_mtok": 1.50, "output_per_mtok": 7.50},
    "gemini-4-argon": {"input_per_mtok": 4.00, "output_per_mtok": 20.00},
    "gemini-3.1-pro-preview": {"input_per_mtok": 2.00, "output_per_mtok": 12.00},
    "gemini-2.5-flash": {"input_per_mtok": 0.30, "output_per_mtok": 2.50},
    "gemini-2.5-pro": {"input_per_mtok": 1.25, "output_per_mtok": 10.00},
}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="PRREVIEW_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    environment: Literal["dev", "test", "prod"] = "dev"
    log_level: str = "INFO"
    public_base_url: str = "http://localhost:8000"
    database_url: str = "postgresql://prreview:prreview@localhost:55450/prreview"

    # GitHub App
    github_app_id: int | None = None
    github_app_slug: str = "devsecops-pr-review"
    github_private_key: SecretStr | None = None
    github_private_key_path: Path | None = None
    github_webhook_secret: SecretStr = SecretStr("dev-webhook-secret")
    github_api_url: str = "https://api.github.com"
    check_run_name: str = "DevSecOps AI Review"
    # Public links on the dashboard: they must open for people without access to the repository.
    allowlist_request_url: str = Field(
        default="https://github.com/jaisato/devsecops-pr-review-agents/issues/new?template=allowlist-request.yml",
        pattern=r"^(https://|mailto:)\S+$",
    )
    security_contact: str = Field(default="https://github.com/jaisato", pattern=r"^(https://|mailto:)\S+$")

    # Access control, quotas and kill switches (EU AI Act Art. 14)
    bootstrap_allowlist: Annotated[list[str], NoDecode] = Field(default_factory=list)
    default_daily_quota: int = 20
    monthly_llm_budget_usd: float = 50.0
    kill_switch: bool = False
    review_drafts: bool = False

    # LLM (provider agnostic, Gemini by default)
    llm_provider: LLMProvider = "google_genai"
    llm_fast_model: str = "gemini-3.8-flash"
    llm_strong_model: str = "gemini-4-argon"
    llm_fallback_provider: LLMProvider | None = None
    llm_fallback_model: str | None = None
    google_api_key: SecretStr | None = None
    vertex_project: str | None = None
    vertex_location: str = "europe-west4"
    openai_api_key: SecretStr | None = None
    # OpenAI-compatible endpoints (vLLM, Ollama, Azure OpenAI proxies) for self-hosted/open-weights models.
    openai_base_url: str | None = None
    anthropic_api_key: SecretStr | None = None
    llm_timeout_s: float = 120.0
    llm_max_retries: int = 2
    llm_temperature: float = 0.1
    # Override the structured-output strategy (e.g. function_calling for local models whose grammar engines reject regex patterns).
    llm_structured_method: Literal["json_schema", "json_mode", "function_calling"] | None = None
    llm_prices: dict[str, dict[str, float]] = Field(default_factory=lambda: dict(DEFAULT_PRICES))

    # Sandbox runner (separate VM, private network, HMAC-authenticated)
    sandbox_url: str = "http://localhost:8081"
    sandbox_shared_secret: SecretStr = SecretStr("dev-sandbox-secret")
    sandbox_timeout_s: float = 900.0

    # Observability
    langfuse_public_key: str | None = None
    langfuse_secret_key: SecretStr | None = None
    langfuse_base_url: str = "https://cloud.langfuse.com"
    langfuse_public_traces: bool = True
    sentry_dsn: SecretStr | None = None
    release: str = "dev"

    # Review limits
    max_changed_files: int = 50
    max_changed_lines: int = 3000
    max_test_iterations: int = 3
    max_security_groups: int = 8
    max_tests_per_run: int = 6

    @field_validator("bootstrap_allowlist", mode="before")
    @classmethod
    def _split_csv(cls, value: object) -> object:
        if isinstance(value, str):
            return [item.strip().lower() for item in value.split(",") if item.strip()]
        return value

    def private_key_pem(self) -> str | None:
        if self.github_private_key is not None:
            return self.github_private_key.get_secret_value().replace("\\n", "\n")
        if self.github_private_key_path is not None:
            return self.github_private_key_path.read_text()
        return None

    @property
    def sqlalchemy_url(self) -> str:
        url = self.database_url
        for prefix in ("postgresql://", "postgres://"):
            if url.startswith(prefix):
                return "postgresql+psycopg://" + url[len(prefix) :]
        return url

    @property
    def langfuse_enabled(self) -> bool:
        return bool(self.langfuse_public_key and self.langfuse_secret_key)


@lru_cache
def get_settings() -> Settings:
    return Settings()
