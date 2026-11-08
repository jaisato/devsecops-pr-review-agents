"""Runner-side settings. The runner VM never receives GitHub or LLM credentials."""

from __future__ import annotations

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

from prreview.config import DEV_ENVIRONMENTS, InsecureConfigurationError, _published, _secret_advice


class RunnerSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="PRREVIEW_RUNNER_", env_file=".env", extra="ignore", populate_by_name=True
    )

    shared_secret: SecretStr = Field(default=SecretStr(""), validation_alias="PRREVIEW_SANDBOX_SHARED_SECRET")
    environment: str = Field(default="prod", validation_alias="PRREVIEW_ENVIRONMENT")
    runtime: str = "runsc"
    allow_runc: bool = False
    image_tools: str = "ghcr.io/jaisato/devsecops-pr-review-agents/sandbox-tools:latest"
    image_python: str = "ghcr.io/jaisato/devsecops-pr-review-agents/sandbox-python:latest"
    image_node: str = "ghcr.io/jaisato/devsecops-pr-review-agents/sandbox-node:latest"
    egress_network: str = "prreview-sandbox-egress"
    # Addressed by IP: gVisor's netstack bypasses Docker's embedded DNS (127.0.0.11), so a
    # container alias would not resolve inside runsc sandboxes.
    proxy_url: str = "http://172.30.0.2:3128"
    max_concurrency: int = 2
    max_archive_bytes: int = 100 * 1024 * 1024
    max_extracted_bytes: int = 500 * 1024 * 1024
    max_files: int = 30_000
    memory: str = "2g"
    cpus: float = 2.0
    pids_limit: int = 512
    work_uid: int = 10001
    max_report_bytes: int = 5 * 1024 * 1024
    # Per-job workspace (/work) on a size- and inode-capped tmpfs volume, so a job can never fill the host
    # disk. Its pages are RAM: budget max_concurrency x (memory + workspace_size) + ~1 GiB for the host.
    workspace_size: str = Field(default="1536m", pattern=r"^[1-9][0-9]*[kmg]?$")
    workspace_inodes: int = Field(default=250_000, ge=1_000)
    # A request waits at most this long for a free slot, then gets 503 + Retry-After (the client retries).
    queue_timeout_s: float = Field(default=30.0, ge=0)

    def require_strong_secret(self) -> None:
        """Refuse to serve jobs with an empty or published shared secret outside dev/test."""
        if self.environment in DEV_ENVIRONMENTS:
            return
        if not self.shared_secret.get_secret_value().strip():
            raise InsecureConfigurationError(_secret_advice(["sandbox_shared_secret"], "not set"))
        if _published(self.shared_secret):
            raise InsecureConfigurationError(
                _secret_advice(["sandbox_shared_secret"], "publicly known development value")
            )
