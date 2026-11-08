"""Process-wide settings loaded from the environment (12-factor).

Secrets are typed as ``SecretStr`` so they never leak into logs, traces or reprs.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

# "none" disables the LLM agents: reviews run static analysis and the sandbox only (offline local demo).
LLMProvider = Literal["google_genai", "google_vertexai", "openai", "anthropic", "fake", "none"]

DEV_ENVIRONMENTS = frozenset({"dev", "test"})
# Shared secrets that authenticate inbound requests (GitHub webhooks, worker -> sandbox runner jobs).
GUARDED_SECRETS = ("github_webhook_secret", "sandbox_shared_secret")
# Values published in this repository (old defaults, .env.example placeholders, test fixtures): never valid in prod.
KNOWN_WEAK_SECRETS = frozenset(
    {
        "dev-webhook-secret",
        "dev-sandbox-secret",
        "dev-webhook-secret-change-me",
        "dev-sandbox-secret-change-me",
        "change-me",
        "change-me-too",
        "changeme",
        "secret",
        "test-secret",
        "sandbox-secret",
        "s3cret",
    }
)


class InsecureConfigurationError(ValueError):
    """A shared secret is missing or publicly known outside a dev/test environment."""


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

    # Secure by default: dev/test relax the secret checks and must be selected explicitly.
    environment: Literal["dev", "test", "prod"] = "prod"
    log_level: str = "INFO"
    public_base_url: str = "http://localhost:8000"
    database_url: str = "postgresql://prreview:prreview@localhost:55450/prreview"

    # GitHub App
    github_app_id: int | None = None
    github_app_slug: str = "devsecops-pr-review"
    github_private_key: SecretStr | None = None
    github_private_key_path: Path | None = None
    github_webhook_secret: SecretStr = SecretStr("")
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
    sandbox_shared_secret: SecretStr = SecretStr("")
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

    # Worker lifecycle, maintenance sweeps and data retention (GDPR Art. 5(1)(e) storage limitation)
    # Below the container stop grace period (compose: 2m) so aborted jobs release their queue locks.
    worker_shutdown_timeout_s: float = Field(default=90.0, gt=0)
    # A job whose worker has not sent a heartbeat for this long is treated as lost (SIGKILL, OOM, host crash).
    stalled_job_after_s: float = Field(default=600.0, ge=60)
    approval_ttl_days: int = Field(default=14, ge=1)
    retention_runs_days: int = Field(default=365, ge=1)
    retention_deliveries_days: int = Field(default=30, ge=1)
    retention_jobs_days: int = Field(default=30, ge=1)
    retention_uninstalled_days: int = Field(default=30, ge=1)
    retention_audit_days: int = Field(default=730, ge=1)
    # Signs exported audit-chain anchors; keep it out of the database and ideally out of the api/worker env.
    audit_anchor_key: SecretStr | None = None

    @field_validator("bootstrap_allowlist", mode="before")
    @classmethod
    def _split_csv(cls, value: object) -> object:
        if isinstance(value, str):
            return [item.strip().lower() for item in value.split(",") if item.strip()]
        return value

    @model_validator(mode="after")
    def _reject_published_secrets(self) -> Self:
        if self.environment not in DEV_ENVIRONMENTS:
            weak = [name for name in GUARDED_SECRETS if _published(getattr(self, name))]
            if weak:
                raise InsecureConfigurationError(_secret_advice(weak, "publicly known development value"))
        return self

    def require_secrets(self, *names: str) -> None:
        """Fail fast when a component that authenticates requests starts without a real secret."""
        if self.environment in DEV_ENVIRONMENTS:
            return
        missing = [name for name in names if not getattr(self, name).get_secret_value().strip()]
        if missing:
            raise InsecureConfigurationError(_secret_advice(missing, "not set"))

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


def _published(secret: SecretStr) -> bool:
    value = secret.get_secret_value().strip().lower()
    # Any template placeholder ("...change-me...") counts, not only the values listed today.
    return value in KNOWN_WEAK_SECRETS or "change-me" in value or "changeme" in value


def _secret_advice(names: list[str], problem: str) -> str:
    env = ", ".join(f"PRREVIEW_{name.upper()}" for name in names)
    return (
        f"{env}: {problem}; generate a random value (for example `openssl rand -hex 32`) "
        "or set PRREVIEW_ENVIRONMENT=dev for local development"
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()
