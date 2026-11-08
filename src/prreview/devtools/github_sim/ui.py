"""Minimal HTML UI of the simulator (no JavaScript): open cases, act as the maintainer, read the results.

Everything the app publishes is untrusted text: templates autoescape it and show Markdown raw in <pre>.
"""

from __future__ import annotations

import time
from collections import defaultdict
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import quote, urlsplit

import jinja2
from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from prreview.devtools.github_sim.cases import CaseCatalog
from prreview.devtools.github_sim.control import pull_state, pull_summary
from prreview.devtools.github_sim.service import SimService
from prreview.devtools.github_sim.store import SimGitHub, utcnow

router = APIRouter()
REFRESH_S = 3
REFRESH_WINDOW_S = 300


def http_url(value: Any) -> str | None:
    """Only http(s) URLs become links; anything else (javascript:, data:, ...) stays plain text."""
    if not isinstance(value, str):
        return None
    parts = urlsplit(value)
    return value if parts.scheme in ("http", "https") and parts.netloc else None


def _environment() -> jinja2.Environment:
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(Path(__file__).parent / "templates"),
        autoescape=True,
        undefined=jinja2.StrictUndefined,
    )
    env.filters["short"] = lambda sha: str(sha or "")[:7]
    env.filters["http_url"] = http_url
    env.filters["segment"] = lambda value: quote(str(value), safe="")
    return env


templates = Jinja2Templates(env=_environment())


def _pull_path(full_name: str, number: int) -> str:
    owner, _, name = full_name.partition("/")
    return f"/{quote(owner)}/{quote(name)}/pull/{number}"


def _refresh(sim: SimGitHub, full_name: str, number: int) -> int | None:
    """Reload the page while the app is expected to react to the last simulated action."""
    meta = sim.meta(full_name, number)
    if (utcnow() - meta.last_action_at).total_seconds() > REFRESH_WINDOW_S:
        return None
    owner, _, name = full_name.partition("/")
    _, pr = sim.pull(owner, name, number)
    runs = [r for r in sim.check_runs.values() if r["repo"] == full_name and r["head_sha"] == pr.head_sha]
    latest = max(runs, key=lambda r: r["id"]) if runs else None
    if latest and latest["status"] == "completed" and latest["updated_ts"] >= meta.last_action_at.timestamp():
        return None
    return REFRESH_S


def _context(request: Request, **values: Any) -> dict[str, Any]:
    settings = request.app.state.settings
    return {"settings": settings, "dashboard_url": http_url(settings.dashboard_url), **values}


@router.get("/", response_class=HTMLResponse)
async def index(request: Request) -> HTMLResponse:
    sim: SimGitHub = request.app.state.sim
    catalog: CaseCatalog = request.app.state.catalog
    groups: dict[str, list[Any]] = defaultdict(list)
    for case in catalog.all():
        groups[case.source].append(case)
    pulls = [pull_summary(sim, full_name, number) for full_name, number in reversed(list(sim.pull_meta))]
    deliveries = [d.summary() for d in reversed(sim.deliveries)][:20]
    return templates.TemplateResponse(
        request, "index.html", _context(request, groups=dict(groups), pulls=pulls, deliveries=deliveries)
    )


@router.get("/{owner}/{repo}/pull/{number}", response_class=HTMLResponse)
async def pull_page(owner: str, repo: str, number: int, request: Request) -> HTMLResponse:
    sim: SimGitHub = request.app.state.sim
    state = pull_state(sim, owner, repo, number)
    return templates.TemplateResponse(
        request,
        "pull.html",
        _context(
            request,
            state=state,
            pr=state["pull_request"],
            full_name=f"{owner}/{repo}",
            refresh=_refresh(sim, f"{owner}/{repo}", number),
            now=time.strftime("%H:%M:%S"),
        ),
    )


def _service(request: Request) -> SimService:
    return request.app.state.service


def _back(full_name: str, numbers: list[int]) -> RedirectResponse:
    return RedirectResponse(_pull_path(full_name, numbers[-1]) if numbers else "/", status_code=303)


@router.post("/ui/pulls")
async def ui_open_case(case: Annotated[str, Form()], request: Request) -> RedirectResponse:
    pr, _ = await _service(request).open_case(case)
    return RedirectResponse(_pull_path(f"{request.app.state.settings.owner}/{case}", pr.number), status_code=303)


@router.post("/ui/pulls/{owner}/{repo}/{number}/push")
async def ui_push(owner: str, repo: str, number: int, request: Request) -> RedirectResponse:
    await _service(request).push(owner, repo, number)
    return RedirectResponse(_pull_path(f"{owner}/{repo}", number), status_code=303)


@router.post("/ui/pulls/{owner}/{repo}/{number}/comments")
async def ui_comment(
    owner: str, repo: str, number: int, body: Annotated[str, Form(max_length=65536)], request: Request
) -> RedirectResponse:
    await _service(request).comment(owner, repo, number, body)
    return RedirectResponse(_pull_path(f"{owner}/{repo}", number), status_code=303)


@router.post("/ui/check-runs/{check_run_id}/actions/{identifier}")
async def ui_press(check_run_id: int, identifier: str, request: Request) -> RedirectResponse:
    sim: SimGitHub = request.app.state.sim
    await _service(request).press(check_run_id, identifier)
    record = sim.check_run(check_run_id)
    return _back(record["repo"], sim.pulls_for_sha(record["repo"], record["head_sha"]))


@router.post("/ui/check-runs/{check_run_id}/rerequest")
async def ui_rerequest(check_run_id: int, request: Request) -> RedirectResponse:
    sim: SimGitHub = request.app.state.sim
    await _service(request).rerequest(check_run_id)
    record = sim.check_run(check_run_id)
    return _back(record["repo"], sim.pulls_for_sha(record["repo"], record["head_sha"]))


@router.post("/ui/deliveries/{guid}/redeliver")
async def ui_redeliver(guid: str, request: Request) -> RedirectResponse:
    delivery = await _service(request).redeliver(guid)
    if delivery.repo and delivery.number:
        return _back(delivery.repo, [delivery.number])
    return RedirectResponse("/", status_code=303)
