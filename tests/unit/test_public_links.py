from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
import pytest
from pydantic import ValidationError

from prreview.api import dashboard
from prreview.api.app import create_app
from prreview.config import Settings

STATS = {
    "days": 30,
    "runs": 0,
    "completed": 0,
    "awaiting_approval": 0,
    "repositories": 0,
    "findings_by_severity": {},
    "latency_p50_s": None,
    "latency_p95_s": None,
    "cost_p50_usd": None,
    "cost_p95_usd": None,
    "cost_total_usd": 0.0,
}


def test_public_links_come_from_the_environment(monkeypatch):
    defaults = Settings(_env_file=None)  # type: ignore[call-arg]
    assert defaults.allowlist_request_url.startswith("https://github.com/")
    assert defaults.security_contact.startswith("https://")

    monkeypatch.setenv("PRREVIEW_ALLOWLIST_REQUEST_URL", "https://forms.example.org/allowlist")
    monkeypatch.setenv("PRREVIEW_SECURITY_CONTACT", "mailto:security@example.org")
    configured = Settings(_env_file=None)  # type: ignore[call-arg]
    assert configured.allowlist_request_url == "https://forms.example.org/allowlist"
    assert configured.security_contact == "mailto:security@example.org"


@pytest.mark.parametrize("value", ["javascript:alert(1)", "http://example.org/form", "https://exa mple.org", ""])
@pytest.mark.parametrize("field", ["allowlist_request_url", "security_contact"])
def test_public_links_must_be_https_or_mailto(field, value):
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **{field: value})  # type: ignore[call-arg]


async def test_dashboard_renders_the_configured_links(settings, monkeypatch):
    @asynccontextmanager
    async def sessions() -> AsyncIterator[None]:
        yield None

    async def dashboard_stats(_session):
        return STATS

    async def recent_public_runs(_session, limit=20):
        return []

    monkeypatch.setattr(dashboard.repo, "dashboard_stats", dashboard_stats)
    monkeypatch.setattr(dashboard.repo, "recent_public_runs", recent_public_runs)
    monkeypatch.setattr(dashboard, "_eval_summary", lambda: None)
    configured = settings.model_copy(
        update={
            "allowlist_request_url": "https://forms.example.org/allowlist",
            "security_contact": "mailto:security@example.org",
        }
    )
    app = create_app(configured, sessions=sessions, enqueuer=object(), control=object(), open_queue=False)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/")

    assert response.status_code == 200
    assert 'href="https://forms.example.org/allowlist"' in response.text
    assert 'href="mailto:security@example.org"' in response.text
    assert "issues/new?template=allowlist-request.yml" not in response.text
