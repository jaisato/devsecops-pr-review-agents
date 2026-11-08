"""JSON control API (``/_sim``): act as the simulated contributor/maintainer, inspect what the app published.

Development only and unauthenticated: the simulator is published on 127.0.0.1 only.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from prreview.devtools.github_sim.cases import CaseCatalog, validate_snapshot
from prreview.devtools.github_sim.service import SimService
from prreview.devtools.github_sim.store import Delivery, SimGitHub

router = APIRouter(prefix="/_sim")


class OpenPullRequest(BaseModel):
    """Either a dataset case id, or an inline change (repository name, title, base and head files)."""

    model_config = ConfigDict(extra="forbid")

    case: str | None = None
    repo: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
    title: str = Field(default="Simulated change", min_length=1, max_length=256)
    body: str = Field(default="", max_length=65536)
    base_files: dict[str, str] = Field(default_factory=dict)
    head_files: dict[str, str] = Field(default_factory=dict)

    @field_validator("base_files", "head_files")
    @classmethod
    def _check_files(cls, files: dict[str, str]) -> dict[str, str]:
        return validate_snapshot(files)

    @model_validator(mode="after")
    def _one_source(self) -> OpenPullRequest:
        if (self.case is None) == (self.repo is None):
            raise ValueError("give either a case id or a repo with base_files/head_files")
        if self.repo is not None and self.base_files == self.head_files:
            raise ValueError("head_files must differ from base_files")
        return self


class PushCommit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # path -> new content (None deletes the file); empty: append a line to CHANGELOG.md
    files: dict[str, str | None] | None = None


class NewComment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    body: str = Field(min_length=1, max_length=65536)


def _service(request: Request) -> SimService:
    return request.app.state.service


def _sim(request: Request) -> SimGitHub:
    return request.app.state.sim


def pull_summary(sim: SimGitHub, full_name: str, number: int) -> dict[str, Any]:
    owner, _, name = full_name.partition("/")
    _, pr = sim.pull(owner, name, number)
    meta = sim.meta(full_name, number)
    head_runs = [r for r in sim.check_runs.values() if r["repo"] == full_name and r["head_sha"] == pr.head_sha]
    latest = max(head_runs, key=lambda r: r["id"]) if head_runs else None
    return {
        "repo": full_name,
        "number": number,
        "title": pr.title,
        "case": meta.case_id,
        "head_sha": pr.head_sha,
        "html_url": sim.pull_url(full_name, number),
        "updated_at": meta.updated_at.isoformat(),
        "check_run": None
        if latest is None
        else {
            "id": latest["id"],
            "status": latest["status"],
            "conclusion": latest["conclusion"],
            "title": latest["output"].get("title"),
        },
        "reviews": sum(1 for r in sim.reviews if r["repo"] == full_name and r["number"] == number),
    }


def pull_state(sim: SimGitHub, owner: str, name: str, number: int) -> dict[str, Any]:
    """Everything about one pull request: what the contributor pushed and what the app published."""
    repo, pr = sim.pull(owner, name, number)
    full_name = f"{owner}/{name}"
    meta = sim.meta(full_name, number)
    runs = sorted(
        (r for r in sim.check_runs.values() if r["repo"] == full_name and r["head_sha"] in meta.commits),
        key=lambda r: r["id"],
        reverse=True,
    )
    return {
        "pull_request": sim.pull_json(owner, name, number),
        "case": meta.case_id,
        "html_url": sim.pull_url(full_name, number),
        "commits": meta.commits,
        "files": sim.diff_files(repo, pr.base_sha, pr.head_sha),
        "check_runs": [sim.check_run_json(r, details=True) for r in runs],
        "reviews": [
            sim.review_json(r, details=True) for r in sim.reviews if r["repo"] == full_name and r["number"] == number
        ],
        "comments": [sim.comment_json(c) for c in sim.comments if c["repo"] == full_name and c["number"] == number],
        "deliveries": [d.summary() for d in reversed(sim.deliveries) if d.repo == full_name and d.number == number],
    }


def _created(sim: SimGitHub, full_name: str, number: int, delivery: Delivery) -> dict[str, Any]:
    return {**pull_summary(sim, full_name, number), "delivery": delivery.summary()}


@router.get("/cases")
async def list_cases(request: Request) -> list[dict[str, Any]]:
    catalog: CaseCatalog = request.app.state.catalog
    return [
        {"id": c.id, "title": c.title, "language": c.language, "summary": c.summary, "source": c.source}
        for c in catalog.all()
    ]


@router.post("/pulls", status_code=201)
async def open_pull_request(spec: OpenPullRequest, request: Request) -> dict[str, Any]:
    service = _service(request)
    if spec.case is not None:
        pr, delivery = await service.open_case(spec.case)
        repo_name = spec.case
    else:
        repo_name = str(spec.repo)
        pr, delivery = await service.open_pull_request(
            repo_name=repo_name,
            title=spec.title,
            body=spec.body,
            base_files=spec.base_files,
            head_files=spec.head_files,
        )
    return _created(_sim(request), f"{service.sim.settings.owner}/{repo_name}", pr.number, delivery)


@router.get("/pulls")
async def list_pull_requests(request: Request) -> list[dict[str, Any]]:
    sim = _sim(request)
    return [pull_summary(sim, full_name, number) for full_name, number in reversed(list(sim.pull_meta))]


@router.get("/pulls/{owner}/{repo}/{number}")
async def get_pull_request(owner: str, repo: str, number: int, request: Request) -> dict[str, Any]:
    return pull_state(_sim(request), owner, repo, number)


@router.post("/pulls/{owner}/{repo}/{number}/push")
async def push_commit(
    owner: str, repo: str, number: int, request: Request, spec: PushCommit | None = None
) -> dict[str, Any]:
    delivery = await _service(request).push(owner, repo, number, spec.files if spec else None)
    return _created(_sim(request), f"{owner}/{repo}", number, delivery)


@router.post("/pulls/{owner}/{repo}/{number}/comments")
async def comment(owner: str, repo: str, number: int, spec: NewComment, request: Request) -> dict[str, Any]:
    delivery = await _service(request).comment(owner, repo, number, spec.body)
    return {"delivery": delivery.summary()}


@router.get("/check-runs")
async def list_check_runs(
    request: Request, status: str | None = None, conclusion: str | None = None
) -> list[dict[str, Any]]:
    sim = _sim(request)
    runs = sorted(sim.check_runs.values(), key=lambda r: r["id"], reverse=True)
    return [
        sim.check_run_json(r, details=True)
        for r in runs
        if (status is None or r["status"] == status) and (conclusion is None or r["conclusion"] == conclusion)
    ]


@router.post("/check-runs/{check_run_id}/actions/{identifier}")
async def press_action(check_run_id: int, identifier: str, request: Request) -> dict[str, Any]:
    delivery = await _service(request).press(check_run_id, identifier)
    return {"delivery": delivery.summary()}


@router.post("/check-runs/{check_run_id}/rerequest")
async def rerequest(check_run_id: int, request: Request) -> dict[str, Any]:
    delivery = await _service(request).rerequest(check_run_id)
    return {"delivery": delivery.summary()}


@router.get("/deliveries")
async def list_deliveries(request: Request) -> list[dict[str, Any]]:
    return [d.summary() for d in reversed(_sim(request).deliveries)]


@router.post("/deliveries/{guid}/redeliver")
async def redeliver(guid: str, request: Request) -> dict[str, Any]:
    delivery = await _service(request).redeliver(guid)
    return {"delivery": delivery.summary()}
