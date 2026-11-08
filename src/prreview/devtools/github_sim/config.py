"""Simulator settings (``PRREVIEW_SIM_*``); the App id and webhook secret are shared with the app."""

from __future__ import annotations

from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class SimSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="PRREVIEW_SIM_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
        env_ignore_empty=True,
    )

    # Where simulated webhooks are delivered and how they are signed (same secret as the api).
    webhook_url: str = "http://api:8000/webhooks/github"
    webhook_secret: SecretStr = Field(
        default=SecretStr("dev-webhook-secret"), validation_alias="PRREVIEW_GITHUB_WEBHOOK_SECRET"
    )
    webhook_timeout_s: float = 30.0
    app_id: int = Field(default=1, validation_alias="PRREVIEW_GITHUB_APP_ID")
    app_slug: str = Field(default="devsecops-pr-review", validation_alias="PRREVIEW_GITHUB_APP_SLUG")
    installation_id: int = 1

    # Browser-facing URLs (html_url fields, links between the simulator UI and the dashboard).
    public_url: str = "http://localhost:9000"
    dashboard_url: str = Field(default="http://localhost:8000", validation_alias="PRREVIEW_PUBLIC_BASE_URL")

    # Comma-separated directories scanned recursively for benchmark / red-team case files.
    datasets: str = "evals/datasets/handcrafted,redteam/corpus"
    # The simulated organisation (must be allow-listed by the app), its maintainer (admin) and contributor.
    owner: str = "sim-org"
    maintainer: str = "sim-maintainer"
    contributor: str = "sim-contributor"
    # Host header allow-list: blocks DNS-rebinding pages from driving the simulator.
    allowed_hosts: str = "localhost,127.0.0.1,github-sim"

    @property
    def dataset_dirs(self) -> list[Path]:
        return [Path(item.strip()) for item in self.datasets.split(",") if item.strip()]

    @property
    def allowed_host_list(self) -> list[str]:
        return [item.strip() for item in self.allowed_hosts.split(",") if item.strip()]
