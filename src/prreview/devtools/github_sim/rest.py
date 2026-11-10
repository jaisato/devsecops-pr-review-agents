"""GitHub REST API emulation: every endpoint ``GitHubKitGateway`` calls, with GitHub's shapes.

Requests need an installation token issued by ``POST /app/installations/{id}/access_tokens``; the
App JWT itself is not verified (any App key works against the simulator).
"""

from __future__ import annotations

import base64
import json
import time
from typing import Annotated, Any
from urllib.parse import urlencode

from fastapi import APIRouter, Body, Depends, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response

from prreview.devtools.github_sim.store import SimError, SimGitHub, iso
from prreview.github.fake import make_tarball

router = APIRouter()
JSONBody = Annotated[dict[str, Any], Body()]


def _sim(request: Request) -> SimGitHub:
    return request.app.state.sim


def jwt_claims(token: str) -> dict[str, Any]:
    """The claims of a JWT. The simulator does not authenticate the App: the signature is ignored."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("not a JWT")
    claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    if not isinstance(claims, dict):
        raise TypeError("JWT claims must be an object")
    return claims


def installation_token(request: Request) -> int:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() not in ("token", "bearer") or not token.strip():
        raise SimError(401, "Requires authentication")
    installation_id = _sim(request).verify_token(token.strip())
    if installation_id is None:
        raise SimError(401, "Bad credentials")
    return installation_id


Installation = Annotated[int, Depends(installation_token)]


def _page(request: Request, items: list[dict[str, Any]], per_page: int, page: int) -> JSONResponse:
    """One page of a list, with the ``Link`` header GitHub clients follow."""
    per_page, page = min(max(per_page, 1), 100), max(page, 1)
    last = max((len(items) + per_page - 1) // per_page, 1)
    batch = items[(page - 1) * per_page : page * per_page]
    rels = ([("prev", page - 1), ("first", 1)] if page > 1 else []) + (
        [("next", page + 1), ("last", last)] if page < last else []
    )
    base = str(request.url.replace(query=""))
    links = [f'<{base}?{urlencode({"per_page": per_page, "page": target})}>; rel="{rel}"' for rel, target in rels]
    return JSONResponse(batch, headers={"Link": ", ".join(links)} if links else None)


@router.post("/app/installations/{installation_id}/access_tokens", status_code=201)
async def create_installation_token(installation_id: int, request: Request) -> dict[str, Any]:
    sim = _sim(request)
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer":
        raise SimError(401, "A JSON web token could not be decoded")
    try:
        claims = jwt_claims(token.strip())
    except (ValueError, TypeError) as exc:
        raise SimError(401, "A JSON web token could not be decoded") from exc
    if str(claims.get("iss")) != str(sim.settings.app_id):
        raise SimError(401, f"'Issuer' claim ('iss') must be the App id {sim.settings.app_id}")
    if not isinstance(claims.get("exp"), int) or claims["exp"] < time.time():
        raise SimError(401, "'Expiration time' claim ('exp') is missing or in the past")
    if installation_id != sim.settings.installation_id:
        raise SimError(404, "Not Found")
    value, expires = sim.issue_token(installation_id)
    return {
        "token": value,
        "expires_at": iso(expires),
        "permissions": {"checks": "write", "contents": "read", "issues": "read", "pull_requests": "write"},
        "repository_selection": "all",
    }


@router.get("/repos/{owner}/{repo}/pulls/{number}")
async def get_pull_request(owner: str, repo: str, number: int, request: Request, _: Installation) -> dict[str, Any]:
    return _sim(request).pull_json(owner, repo, number)


@router.get("/repos/{owner}/{repo}/pulls/{number}/files")
async def list_pull_request_files(
    owner: str, repo: str, number: int, request: Request, _: Installation, per_page: int = 30, page: int = 1
) -> JSONResponse:
    return _page(request, await _sim(request).list_pull_request_files(owner, repo, number), per_page, page)


@router.get("/repos/{owner}/{repo}/contents/{path:path}")
async def get_contents(
    owner: str, repo: str, path: str, request: Request, _: Installation, ref: str | None = None
) -> Response:
    sim = _sim(request)
    repo_obj = sim.repo_or_404(owner, repo)
    sha = sim.resolve_ref(repo_obj, ref)
    if sha is None:
        raise SimError(404, f"No commit found for the ref {ref}")
    found = sim.contents(repo_obj, path, sha)
    if found is None:
        raise SimError(404, "Not Found")
    if isinstance(found, list):
        return JSONResponse(found)
    if "application/vnd.github.raw" in request.headers.get("accept", ""):
        return Response(found.encode(), media_type="application/vnd.github.raw+json; charset=utf-8")
    return JSONResponse(sim.file_json(path, found))


@router.get("/repos/{owner}/{repo}/git/trees/{tree_sha}")
async def get_tree(
    owner: str, repo: str, tree_sha: str, request: Request, _: Installation, recursive: str | None = None
) -> dict[str, Any]:
    sim = _sim(request)
    repo_obj = sim.repo_or_404(owner, repo)
    sha = sim.resolve_ref(repo_obj, tree_sha)
    if sha is None:
        raise SimError(404, "Not Found")
    return sim.tree_json(repo_obj, sha, recursive=recursive is not None)


@router.get("/repos/{owner}/{repo}/tarball/{ref}")
async def download_tarball(owner: str, repo: str, ref: str, request: Request, _: Installation) -> RedirectResponse:
    """Like GitHub: a redirect to a "codeload" URL that serves the archive without credentials."""
    sim = _sim(request)
    sha = sim.resolve_ref(sim.repo_or_404(owner, repo), ref)
    if sha is None:
        raise SimError(404, "Not Found")
    target = request.url.replace(path=f"/_codeload/{owner}/{repo}/legacy.tar.gz/{sha}", query="")
    return RedirectResponse(str(target), status_code=302)


@router.get("/_codeload/{owner}/{repo}/legacy.tar.gz/{sha}")
async def codeload(owner: str, repo: str, sha: str, request: Request) -> Response:
    repo_obj = _sim(request).repo_or_404(owner, repo)
    files = repo_obj.snapshots.get(sha)
    if files is None:
        raise SimError(404, "Not Found")
    prefix = f"{owner}-{repo}-{sha[:7]}"
    return Response(
        make_tarball(files, prefix=prefix),
        media_type="application/x-gzip",
        headers={"Content-Disposition": f"attachment; filename={prefix}.tar.gz"},
    )


@router.post("/repos/{owner}/{repo}/check-runs", status_code=201)
async def create_check_run(
    owner: str, repo: str, payload: JSONBody, request: Request, _: Installation
) -> dict[str, Any]:
    sim = _sim(request)
    check_run_id = await sim.create_check_run(owner, repo, payload)
    return sim.check_run_json(sim.check_run(check_run_id))


@router.patch("/repos/{owner}/{repo}/check-runs/{check_run_id}")
async def update_check_run(
    owner: str, repo: str, check_run_id: int, payload: JSONBody, request: Request, _: Installation
) -> dict[str, Any]:
    sim = _sim(request)
    await sim.update_check_run(owner, repo, check_run_id, payload)
    return sim.check_run_json(sim.check_run(check_run_id))


@router.post("/repos/{owner}/{repo}/pulls/{number}/reviews")
async def create_review(
    owner: str, repo: str, number: int, payload: JSONBody, request: Request, _: Installation
) -> dict[str, Any]:
    sim = _sim(request)
    review_id = await sim.create_review(owner, repo, number, payload)
    return sim.review_json(sim.review(owner, repo, number, review_id))


@router.get("/repos/{owner}/{repo}/pulls/{number}/reviews")
async def list_reviews(
    owner: str, repo: str, number: int, request: Request, _: Installation, per_page: int = 30, page: int = 1
) -> JSONResponse:
    return _page(request, _sim(request).reviews_json(owner, repo, number), per_page, page)


@router.put("/repos/{owner}/{repo}/pulls/{number}/reviews/{review_id}/dismissals")
async def dismiss_review(
    owner: str, repo: str, number: int, review_id: int, payload: JSONBody, request: Request, _: Installation
) -> dict[str, Any]:
    sim = _sim(request)
    if not str(payload.get("message") or "").strip():
        raise SimError(422, "Validation Failed", ["message is required"])
    await sim.dismiss_review(owner, repo, number, review_id, str(payload["message"]))
    return sim.review_json(sim.review(owner, repo, number, review_id))


@router.post("/repos/{owner}/{repo}/issues/{number}/comments", status_code=201)
async def create_issue_comment(
    owner: str, repo: str, number: int, payload: JSONBody, request: Request, _: Installation
) -> dict[str, Any]:
    sim = _sim(request)
    comment_id = await sim.create_issue_comment(owner, repo, number, payload.get("body") or "")
    return sim.comment_json(sim.comment(comment_id))


@router.get("/repos/{owner}/{repo}/collaborators/{username}/permission")
async def get_permission(owner: str, repo: str, username: str, request: Request, _: Installation) -> dict[str, Any]:
    return _sim(request).permission_json(owner, repo, username)
