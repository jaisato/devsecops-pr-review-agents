"""FastAPI application of the GitHub simulator (development only, never deployed).

Exposes three surfaces on one port: the GitHub REST API subset the app uses (``/app``, ``/repos``),
a JSON control API (``/_sim``) and a minimal HTML UI (``/``). It performs no authentication of
people; bind it to 127.0.0.1 (docker-compose.dev.yml does).
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from prreview import __version__
from prreview.devtools.github_sim import control, rest, ui
from prreview.devtools.github_sim.cases import CaseCatalog
from prreview.devtools.github_sim.config import SimSettings
from prreview.devtools.github_sim.hooks import WebhookSender
from prreview.devtools.github_sim.service import SimService
from prreview.devtools.github_sim.store import SimError, SimGitHub

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; "
        "frame-ancestors 'none'; base-uri 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
API_PREFIXES = ("/app/", "/repos/", "/_sim/", "/_codeload/")
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def cross_site_write(request: Request) -> bool:
    """A browser write coming from another origin (CSRF): blocked even though nothing is authenticated."""
    if request.method in SAFE_METHODS:
        return False
    if request.headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none"):
        return True
    origin = request.headers.get("origin")
    return bool(origin) and urlsplit(origin).netloc != request.headers.get("host", "")


def _error_response(request: Request, exc: SimError) -> Response:
    if request.url.path.startswith(API_PREFIXES):
        body: dict[str, object] = {
            "message": exc.message,
            "documentation_url": "https://docs.github.com/rest",
            "status": str(exc.status),
        }
        if exc.errors:
            body["errors"] = exc.errors
        return JSONResponse(body, status_code=exc.status)
    page = ui.templates.get_template("error.html").render(status=exc.status, message=exc.message, errors=exc.errors)
    return HTMLResponse(page, status_code=exc.status)


def create_sim_app(settings: SimSettings | None = None, *, webhook_client: httpx.AsyncClient | None = None) -> FastAPI:
    settings = settings or SimSettings()
    client = webhook_client or httpx.AsyncClient()

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        if webhook_client is None:
            await client.aclose()

    app = FastAPI(
        title="prreview GitHub simulator (development only)",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    sim = SimGitHub(settings)
    catalog = CaseCatalog(settings.dataset_dirs)
    app.state.settings = settings
    app.state.sim = sim
    app.state.catalog = catalog
    app.state.service = SimService(sim, catalog, WebhookSender(client, settings))

    @app.exception_handler(SimError)
    async def sim_error(request: Request, exc: SimError) -> Response:
        return _error_response(request, exc)

    @app.middleware("http")
    async def guard(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        if cross_site_write(request):
            return JSONResponse({"message": "cross-site request blocked"}, status_code=403)
        response = await call_next(request)
        for key, value in SECURITY_HEADERS.items():
            response.headers.setdefault(key, value)
        return response

    # Outermost: reject unexpected Host headers (DNS rebinding) before anything else runs.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_host_list)

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    app.include_router(rest.router)
    app.include_router(control.router)
    app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")
    app.include_router(ui.router)
    return app
