"""FastAPI application factory."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text

from prreview import __version__
from prreview.api import dashboard, webhooks
from prreview.config import Settings, get_settings
from prreview.logging import configure_logging, get_logger
from prreview.observability.errors import init_error_tracking

log = get_logger(__name__)

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
}


def create_app(
    settings: Settings | None = None,
    *,
    sessions: Any = None,
    enqueuer: Any = None,
    control: Any = None,
    open_queue: bool = True,
) -> FastAPI:
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        engine = None
        if app.state.sessions is None:
            from prreview.persistence.db import make_engine, make_session_factory

            engine = make_engine(settings)
            app.state.sessions = make_session_factory(engine)
        if app.state.enqueuer is None:
            from prreview.queue.admission import ProcrastinateEnqueuer

            app.state.enqueuer = ProcrastinateEnqueuer(app.state.sessions, settings)
        if app.state.control is None:
            app.state.control = webhooks.ProcrastinateControl()
        if open_queue:
            from prreview.queue.app import app as queue_app

            async with queue_app.open_async():
                yield
        else:
            yield
        if engine is not None:
            await engine.dispose()

    configure_logging(settings.log_level, json=settings.environment != "dev")
    settings.require_secrets("github_webhook_secret")
    if not settings.github_webhook_secret.get_secret_value():
        log.warning("webhook_secret_not_set", effect="every webhook delivery is rejected")
    init_error_tracking(settings, "api")
    app = FastAPI(
        title="DevSecOps multi-agent PR reviewer",
        version=__version__,
        lifespan=lifespan,
        docs_url=None if settings.environment == "prod" else "/docs",
        redoc_url=None,
        openapi_url=None if settings.environment == "prod" else "/openapi.json",
    )
    app.state.settings = settings
    app.state.sessions = sessions
    app.state.enqueuer = enqueuer
    app.state.control = control
    app.state.allowlist_request_url = (
        "https://github.com/jaisato/devsecops-pr-review-agents/issues/new?template=allowlist-request.yml"
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        response = await call_next(request)
        for key, value in SECURITY_HEADERS.items():
            response.headers.setdefault(key, value)
        return response

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/readyz")
    async def readyz(request: Request) -> JSONResponse:
        try:
            async with request.app.state.sessions() as session:
                await session.execute(text("SELECT 1"))
        except Exception:
            return JSONResponse({"status": "unavailable"}, status_code=503)
        return JSONResponse({"status": "ready"})

    app.include_router(webhooks.router)
    app.include_router(dashboard.router)
    from pathlib import Path

    app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")
    return app
