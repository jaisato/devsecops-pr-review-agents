"""Run the GitHub simulator in-process (httpx ASGI transports: no sockets, no Docker)."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from functools import cache
from pathlib import Path
from typing import Any

import httpx
import httpx2
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from pydantic import SecretStr

from prreview.config import Settings
from prreview.devtools.github_sim import SimSettings, create_sim_app
from prreview.github.githubkit_gateway import GitHubAppClients

ROOT = Path(__file__).resolve().parents[1]
DATASETS = f"{ROOT / 'evals/datasets/handcrafted'},{ROOT / 'redteam/corpus'}"
SIM_URL = "http://github-sim:9000"
WEBHOOK_URL = "http://api.test/webhooks/github"
WEBHOOK_SECRET = "test-secret"
APP_ID = 4242
INSTALLATION_ID = 31337
OWNER = "sim-org"


@cache
def app_private_key() -> str:
    """A throwaway App key: the simulator accepts any key, the app still signs real RS256 JWTs."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()


# What prreview's webhook endpoint answers when it accepts each event.
ANSWERS = {
    "pull_request": "queued",
    "check_run": "action dispatched",
    "issue_comment": "command dispatched",
    "ping": "pong",
}


class Receiver:
    """Stands in for the api's webhook endpoint: records deliveries, answers like the real one."""

    def __init__(self) -> None:
        self.answer: str | None = None
        self.status = 202
        self.requests: list[httpx.Request] = []
        self.react: Callable[[str, dict[str, Any]], Awaitable[None]] | None = None
        self.error: Exception | None = None

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        if self.error is not None:
            raise self.error
        self.requests.append(request)
        event, payload = request.headers["X-GitHub-Event"], json.loads(request.content)
        if self.react is not None:
            await self.react(event, payload)
        return httpx.Response(self.status, json={"status": self.answer or ANSWERS.get(event, "ignored")})

    @property
    def events(self) -> list[tuple[str, dict[str, Any]]]:
        return [(r.headers["X-GitHub-Event"], json.loads(r.content)) for r in self.requests]


def sim_settings(**overrides: Any) -> SimSettings:
    values: dict[str, Any] = {
        "webhook_url": WEBHOOK_URL,
        "webhook_secret": WEBHOOK_SECRET,
        "app_id": APP_ID,
        "installation_id": INSTALLATION_ID,
        "datasets": DATASETS,
        "owner": OWNER,
        **overrides,
    }
    return SimSettings(_env_file=None, **values)  # type: ignore[call-arg]


def make_sim(
    transport: httpx.AsyncBaseTransport | None = None, **overrides: Any
) -> tuple[FastAPI, httpx.AsyncClient, Receiver]:
    """The simulator app, a client for its control API/UI and the receiver of its webhooks."""
    receiver = Receiver()
    client = httpx.AsyncClient(transport=transport or httpx.MockTransport(receiver))
    app = create_sim_app(sim_settings(**overrides), webhook_client=client)
    control = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=SIM_URL)
    return app, control, receiver


def app_settings(base: Settings, **overrides: Any) -> Settings:
    """The app configured for the simulator, as docker-compose.dev.yml does."""
    return base.model_copy(
        update={
            "github_app_id": APP_ID,
            "github_private_key": SecretStr(app_private_key()),
            "github_api_url": SIM_URL,
            "github_webhook_secret": SecretStr(WEBHOOK_SECRET),
            **overrides,
        }
    )


def github_clients(settings: Settings, sim_app: FastAPI) -> GitHubAppClients:
    """The production gateway factory, with githubkit's HTTP transport routed into the simulator."""
    return GitHubAppClients(
        settings,
        async_transport=httpx2.ASGITransport(app=sim_app),
        archive_transport=httpx.ASGITransport(app=sim_app),
    )
