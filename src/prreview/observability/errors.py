"""Error tracking through the Sentry SDK pointed at a self-hosted GlitchTip DSN."""

from __future__ import annotations

from typing import Any

from prreview.config import Settings
from prreview.guardrails.redact import redact_text


def _scrub(event: dict[str, Any], _hint: dict[str, Any]) -> dict[str, Any]:
    for exc in (event.get("exception") or {}).get("values", []) or []:
        if isinstance(exc.get("value"), str):
            exc["value"] = redact_text(exc["value"])
    request = event.get("request") or {}
    request.pop("data", None)
    request.pop("cookies", None)
    headers = request.get("headers") or {}
    for key in list(headers):
        if key.lower() in {"authorization", "x-hub-signature-256", "x-sandbox-signature", "cookie"}:
            headers[key] = "[REDACTED]"
    return event


def init_error_tracking(settings: Settings, component: str) -> bool:
    if settings.sentry_dsn is None:
        return False
    import sentry_sdk

    sentry_sdk.init(
        dsn=settings.sentry_dsn.get_secret_value(),
        environment=settings.environment,
        release=settings.release,
        send_default_pii=False,
        traces_sample_rate=0.0,
        before_send=_scrub,  # type: ignore[arg-type]
    )
    sentry_sdk.set_tag("component", component)
    return True
