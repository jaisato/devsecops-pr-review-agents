"""Webhook events of the simulator: GitHub-shaped payloads, HMAC signatures and delivery."""

from __future__ import annotations

import json
import time
from typing import Any

import httpx

from prreview.devtools.github_sim.config import SimSettings
from prreview.devtools.github_sim.store import Delivery, SimGitHub, iso, utcnow
from prreview.github.webhook_security import sign


def pull_request_event(
    sim: SimGitHub, owner: str, name: str, number: int, action: str, *, before: str | None = None
) -> dict[str, Any]:
    repo, pr = sim.pull(owner, name, number)
    payload: dict[str, Any] = {
        "action": action,
        "number": number,
        "pull_request": sim.pull_json(owner, name, number),
        "repository": sim.repo_json(repo),
        "installation": sim.installation_json(),
        "sender": sim.user_json(pr.author),
    }
    if action == "synchronize":
        payload.update({"before": before, "after": pr.head_sha})
    return payload


def issue_comment_event(sim: SimGitHub, owner: str, name: str, number: int, comment: dict[str, Any]) -> dict[str, Any]:
    repo, pr = sim.pull(owner, name, number)
    html_url = sim.pull_url(f"{owner}/{name}", number)
    return {
        "action": "created",
        "issue": {
            "number": number,
            "title": pr.title,
            "state": "open",
            "user": sim.user_json(pr.author),
            "html_url": html_url,
            "pull_request": {"html_url": html_url},
        },
        "comment": sim.comment_json(comment),
        "repository": sim.repo_json(repo),
        "installation": sim.installation_json(),
        "sender": comment["user"],
    }


def check_run_event(
    sim: SimGitHub, record: dict[str, Any], action: str, *, sender: str, identifier: str | None = None
) -> dict[str, Any]:
    owner, _, name = record["repo"].partition("/")
    payload: dict[str, Any] = {
        "action": action,
        "check_run": sim.check_run_json(record),
        "repository": sim.repo_json(sim.repo_or_404(owner, name)),
        "installation": sim.installation_json(),
        "sender": sim.user_json(sender),
    }
    if identifier is not None:
        payload["requested_action"] = {"identifier": identifier}
    return payload


class WebhookSender:
    """Signs and POSTs deliveries like GitHub's hookshot (same headers, compact JSON body)."""

    def __init__(self, client: httpx.AsyncClient, settings: SimSettings) -> None:
        self.client = client
        self.settings = settings

    def headers(self, delivery: Delivery, body: bytes) -> dict[str, str]:
        return {
            "Content-Type": "application/json",
            "User-Agent": "GitHub-Hookshot/prreview-sim",
            "X-GitHub-Event": delivery.event,
            "X-GitHub-Delivery": delivery.guid,
            "X-GitHub-Hook-ID": "1",
            "X-GitHub-Hook-Installation-Target-Type": "integration",
            "X-GitHub-Hook-Installation-Target-ID": str(self.settings.app_id),
            "X-Hub-Signature-256": sign(self.settings.webhook_secret.get_secret_value(), body),
        }

    async def send(self, delivery: Delivery) -> Delivery:
        """Deliver (or redeliver, with the same GUID) and record the api's answer."""
        body = json.dumps(delivery.payload, separators=(",", ":")).encode()
        started = time.perf_counter()
        delivery.attempts += 1
        try:
            response = await self.client.post(
                self.settings.webhook_url,
                content=body,
                headers=self.headers(delivery, body),
                timeout=self.settings.webhook_timeout_s,
            )
        except httpx.HTTPError as exc:
            delivery.status_code, delivery.response = None, ""
            delivery.error = f"{exc.__class__.__name__}: {exc}"[:500]
        else:
            delivery.status_code, delivery.response, delivery.error = response.status_code, response.text[:2000], None
        delivery.duration_ms = int((time.perf_counter() - started) * 1000)
        delivery.delivered_at = iso(utcnow())
        return delivery
