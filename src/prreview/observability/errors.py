"""Error tracking through the Sentry SDK pointed at a self-hosted GlitchTip DSN.

Events must not carry repository code, prompts, webhook payloads or job arguments: frame locals and request
bodies are never collected, and messages, breadcrumbs and log records are redacted or dropped before sending.
"""

from __future__ import annotations

import re
from typing import Any

from prreview.config import Settings
from prreview.guardrails.redact import redact_text

_SENSITIVE_HEADERS = {"authorization", "x-hub-signature-256", "x-sandbox-signature", "cookie"}
# Procrastinate logs jobs as ``task[id](kwarg=value, ...)``: keep the task and id, drop the arguments.
_JOB_CALL = re.compile(r"(\b[\w.]+\[\d+\])\((?:[^()]|\([^()]*\))*\)")


def _clean_text(value: str, limit: int = 2000) -> str:
    return redact_text(_JOB_CALL.sub(r"\1(...)", value))[:limit]


def _drop_frame_vars(stacktrace: Any) -> None:
    for frame in (stacktrace or {}).get("frames", []) or []:
        frame.pop("vars", None)


def _scrub(event: dict[str, Any], _hint: dict[str, Any]) -> dict[str, Any]:
    for exc in (event.get("exception") or {}).get("values", []) or []:
        if isinstance(exc.get("value"), str):
            exc["value"] = _clean_text(exc["value"])
        _drop_frame_vars(exc.get("stacktrace"))
    for thread in (event.get("threads") or {}).get("values", []) or []:
        _drop_frame_vars(thread.get("stacktrace"))
    _drop_frame_vars(event.get("stacktrace"))

    # Log records: arguments and extras can hold job kwargs (comment bodies, logins) or payload fragments.
    event.pop("extra", None)
    logentry = event.get("logentry")
    if isinstance(logentry, dict):
        logentry.pop("params", None)
        for key in ("message", "formatted"):
            if isinstance(logentry.get(key), str):
                logentry[key] = _clean_text(logentry[key])
    if isinstance(event.get("message"), str):
        event["message"] = _clean_text(event["message"])
    breadcrumbs = event.get("breadcrumbs")
    crumbs = breadcrumbs.get("values") if isinstance(breadcrumbs, dict) else breadcrumbs
    for crumb in crumbs or []:
        crumb.pop("data", None)
        if isinstance(crumb.get("message"), str):
            crumb["message"] = _clean_text(crumb["message"], 300)

    request = event.get("request") or {}
    for key in ("data", "cookies", "query_string"):
        request.pop(key, None)
    headers = request.get("headers") or {}
    for key in list(headers):
        if key.lower() in _SENSITIVE_HEADERS:
            headers[key] = "[REDACTED]"
    return event


def init_error_tracking(settings: Settings, component: str, **overrides: Any) -> bool:
    if settings.sentry_dsn is None:
        return False
    import sentry_sdk

    options: dict[str, Any] = {
        "dsn": settings.sentry_dsn.get_secret_value(),
        "environment": settings.environment,
        "release": settings.release,
        # PII collection stays off: ``send_default_pii`` is deprecated in sentry-sdk 2.7x and unset means False.
        # Frame locals would ship file contents, prompts, LLM output and raw webhook payloads.
        "include_local_variables": False,
        "max_request_body_size": "never",
        "traces_sample_rate": 0.0,
        "before_send": _scrub,
        **overrides,
    }
    sentry_sdk.init(**options)
    sentry_sdk.set_tag("component", component)
    return True
