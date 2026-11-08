"""Public dashboard (server-rendered Jinja2 + HTMX, no client build step)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates

from prreview.persistence import repository as repo

router = APIRouter()
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
EVAL_REPORT = Path("evals/reports/latest.json")


def _eval_summary() -> dict[str, Any] | None:
    if not EVAL_REPORT.exists():
        return None
    try:
        return json.loads(EVAL_REPORT.read_text())
    except (OSError, json.JSONDecodeError):
        return None


@router.get("/", response_class=HTMLResponse)
async def index(request: Request) -> HTMLResponse:
    async with request.app.state.sessions() as session:
        stats = await repo.dashboard_stats(session)
        runs = await repo.recent_public_runs(session, limit=15)
    settings = request.app.state.settings
    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "stats": stats,
            "runs": runs,
            "evals": _eval_summary(),
            "install_url": f"https://github.com/apps/{settings.github_app_slug}/installations/new",
            "allowlist_url": request.app.state.allowlist_request_url,
            "security_contact": request.app.state.security_contact,
        },
    )


@router.get("/partials/stats", response_class=HTMLResponse)
async def stats_partial(request: Request) -> HTMLResponse:
    async with request.app.state.sessions() as session:
        stats = await repo.dashboard_stats(session)
    return templates.TemplateResponse(request, "_stats.html", {"stats": stats})


@router.get("/api/stats")
async def stats_json(request: Request) -> JSONResponse:
    async with request.app.state.sessions() as session:
        return JSONResponse(await repo.dashboard_stats(session))


@router.get("/runs/{run_id}", response_class=HTMLResponse)
async def run_detail(request: Request, run_id: str) -> HTMLResponse:
    async with request.app.state.sessions() as session:
        run = await repo.get_run(session, run_id)
        findings = await repo.findings_for_run(session, run_id) if run and run.public else []
    if run is None:
        raise HTTPException(status_code=404, detail="run not found")
    return templates.TemplateResponse(request, "run.html", {"run": run, "findings": findings})
