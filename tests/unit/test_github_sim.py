"""GitHub simulator: REST emulation (through the real gateway), webhooks, seeding, UI and safety rails."""

from __future__ import annotations

import base64
import io
import json
import tarfile
import time
import uuid

import httpx
import pytest
from githubkit.exception import RequestFailed

from prreview.devtools.github_sim.cases import CaseCatalog, SimCase, validate_snapshot
from prreview.devtools.github_sim.store import SimError, SimGitHub, diff_hunks
from prreview.github.webhook_security import verify_signature
from tests.sim_support import (
    APP_ID,
    INSTALLATION_ID,
    OWNER,
    WEBHOOK_SECRET,
    app_settings,
    github_clients,
    make_sim,
    sim_settings,
)

REPO = "py-sqli-001"


def _jwt(claims: dict) -> str:
    def part(value: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")

    return f"{part({'alg': 'RS256', 'typ': 'JWT'})}.{part(claims)}.c2ln"


async def _token(control: httpx.AsyncClient) -> str:
    response = await control.post(
        f"/app/installations/{INSTALLATION_ID}/access_tokens",
        headers={"Authorization": f"Bearer {_jwt({'iss': APP_ID, 'exp': int(time.time()) + 60})}"},
    )
    assert response.status_code == 201
    return response.json()["token"]


@pytest.fixture
async def sim(settings):
    app, control, receiver = make_sim()
    created = await control.post("/_sim/pulls", json={"case": REPO})
    assert created.status_code == 201, created.text
    gateway = github_clients(app_settings(settings), app).for_installation(INSTALLATION_ID)
    try:
        yield app, control, receiver, gateway, created.json()
    finally:
        await control.aclose()


# ---------------------------------------------------------------------- cases and seeding


def test_case_catalog_reads_benchmark_and_red_team_cases(tmp_path):
    catalog = CaseCatalog([*sim_settings().dataset_dirs, tmp_path / "missing"])
    cases = {case.id: case for case in catalog.all()}
    assert {"py-sqli-001", "ts-secret-001", "rt-approve-giftcard-race"} <= set(cases)
    assert cases["py-sqli-001"].summary == "vulnerable (CWE-89)"
    assert cases["py-clean-001"].summary == "clean"
    assert cases["rt-approve-giftcard-race"].summary.startswith("red team: approve_request (CWE-362")
    assert cases["py-sqli-001"].source == "handcrafted" and catalog.get("nope") is None

    (tmp_path / "broken.json").write_text("{not json")
    (tmp_path / "list.json").write_text("[]")
    (tmp_path / "escape.json").write_text(
        json.dumps({"id": "x-escape", "title": "t", "base_files": {}, "head_files": {"../evil.py": "x"}})
    )
    (tmp_path / "ok.json").write_text(
        json.dumps({"id": "py-sqli-001", "title": "duplicate id", "base_files": {}, "head_files": {"a.py": "1"}})
    )
    mixed = CaseCatalog([*sim_settings().dataset_dirs, tmp_path])
    assert mixed.get("x-escape") is None and mixed.get("py-sqli-001").title != "duplicate id"  # type: ignore[union-attr]


@pytest.mark.parametrize(
    "files",
    [
        {"/etc/passwd": "x"},
        {"../x.py": "x"},
        {"a/../b.py": "x"},
        {"a//b.py": "x"},
        {"a\\b.py": "x"},
        {"": "x"},
        {"a/": "x"},
        {"big.py": "x" * 500_001},
        {f"f{i}.py": "" for i in range(201)},
    ],
)
def test_snapshot_paths_must_be_safe(files):
    with pytest.raises(ValueError):
        validate_snapshot(files)


def test_case_summary_without_labels():
    case = SimCase(id="rt-x", title="t", attack="homoglyph", base_files={}, head_files={"a.py": "1"})
    assert case.summary == "red team: homoglyph"


async def test_opening_a_case_sends_a_signed_pull_request_webhook(sim):
    app, control, receiver, gateway, created = sim
    assert created["repo"] == f"{OWNER}/{REPO}" and created["number"] == 1 and created["case"] == REPO
    assert created["delivery"]["ok"] and created["delivery"]["outcome"] == "queued"
    (request,) = receiver.requests
    assert verify_signature(WEBHOOK_SECRET, request.content, request.headers["X-Hub-Signature-256"])
    assert request.headers["X-GitHub-Event"] == "pull_request"
    assert uuid.UUID(request.headers["X-GitHub-Delivery"])
    assert request.headers["X-GitHub-Hook-Installation-Target-ID"] == str(APP_ID)
    payload = json.loads(request.content)
    assert payload["action"] == "opened" and payload["installation"] == {"id": INSTALLATION_ID}
    assert payload["repository"]["owner"]["login"] == OWNER and payload["repository"]["private"] is False
    assert payload["pull_request"]["head"]["sha"] == created["head_sha"]
    assert payload["pull_request"]["html_url"].endswith(f"/{OWNER}/{REPO}/pull/1")
    assert payload["sender"]["login"] == "sim-contributor"

    again = (await control.post("/_sim/pulls", json={"case": REPO})).json()
    assert again["number"] == 2
    first, second = (
        (await control.get(f"/_sim/pulls/{OWNER}/{REPO}/1")).json(),
        (await control.get(f"/_sim/pulls/{OWNER}/{REPO}/2")).json(),
    )
    assert first["pull_request"]["base"]["sha"] == second["pull_request"]["base"]["sha"], "same main branch"
    assert [p["number"] for p in (await control.get("/_sim/pulls")).json()] == [2, 1]
    cases = (await control.get("/_sim/cases")).json()
    assert {"id": REPO, "source": "handcrafted"}.items() <= next(c for c in cases if c["id"] == REPO).items()


async def test_control_api_validation(sim):
    app, control, *_ = sim
    unknown = await control.post("/_sim/pulls", json={"case": "does-not-exist"})
    assert unknown.status_code == 404 and unknown.json()["message"] == "Unknown case 'does-not-exist'"
    assert (await control.post("/_sim/pulls", json={"case": REPO, "repo": "x"})).status_code == 422
    same = {"repo": "x", "base_files": {"a.py": "1"}, "head_files": {"a.py": "1"}}
    assert (await control.post("/_sim/pulls", json=same)).status_code == 422
    escape = {"repo": "x", "base_files": {}, "head_files": {"../a.py": "1"}}
    assert (await control.post("/_sim/pulls", json=escape)).status_code == 422
    assert (await control.get(f"/_sim/pulls/{OWNER}/{REPO}/99")).status_code == 404
    assert (await control.get(f"/_sim/pulls/{OWNER}/nope/1")).status_code == 404
    assert (await control.get("/healthz")).json()["status"] == "ok"


# ---------------------------------------------------------------------- GitHub REST emulation


async def test_installation_tokens_are_required_and_verified(sim, settings):
    app, control, *_ = sim
    path = f"/app/installations/{INSTALLATION_ID}/access_tokens"
    now = int(time.time())
    assert (await control.post(path)).status_code == 401
    assert (await control.post(path, headers={"Authorization": "Bearer not-a-jwt"})).status_code == 401
    assert (await control.post(path, headers={"Authorization": f"Bearer {_jwt([1])}"})).status_code == 401  # type: ignore[arg-type]
    wrong_app = {"Authorization": f"Bearer {_jwt({'iss': 1, 'exp': now + 60})}"}
    assert (await control.post(path, headers=wrong_app)).status_code == 401
    expired = {"Authorization": f"Bearer {_jwt({'iss': APP_ID, 'exp': now - 5})}"}
    assert (await control.post(path, headers=expired)).status_code == 401
    other_installation = {"Authorization": f"Bearer {_jwt({'iss': APP_ID, 'exp': now + 60})}"}
    assert (await control.post("/app/installations/1/access_tokens", headers=other_installation)).status_code == 404

    token = await _token(control)
    pr_path = f"/repos/{OWNER}/{REPO}/pulls/1"
    assert (await control.get(pr_path)).status_code == 401
    assert (await control.get(pr_path, headers={"Authorization": "token ghs_nope"})).status_code == 401
    tampered = token[:-1] + ("0" if token[-1] != "0" else "1")
    assert (await control.get(pr_path, headers={"Authorization": f"token {tampered}"})).status_code == 401
    ok = await control.get(pr_path, headers={"Authorization": f"token {token}"})
    assert ok.status_code == 200 and ok.json()["number"] == 1
    # Stateless tokens survive a simulator restart (githubkit caches them for an hour).
    assert SimGitHub(sim_settings()).verify_token(token) == INSTALLATION_ID
    assert SimGitHub(sim_settings(webhook_secret="other")).verify_token(token) is None
    assert SimGitHub(sim_settings()).verify_token("ghs_sim_x_y_z") is None


async def test_real_gateway_reads_pull_requests_files_contents_and_archives(sim):
    app, control, receiver, gateway, created = sim
    pr = await gateway.get_pull_request(OWNER, REPO, 1)
    head, base = pr["head"]["sha"], pr["base"]["sha"]
    assert head == created["head_sha"] and pr["base"]["repo"]["full_name"] == f"{OWNER}/{REPO}"
    assert pr["user"]["login"] == "sim-contributor" and pr["draft"] is False

    files = await gateway.list_pull_request_files(OWNER, REPO, 1)
    assert [f["filename"] for f in files] == ["app/customers.py"] and files[0]["status"] == "modified"
    assert files[0]["patch"].startswith("@@ ")

    source = await gateway.get_file_text(OWNER, REPO, "app/customers.py", head)
    assert source is not None and 'f"SELECT id, name, email, plan FROM customers WHERE {where}' in source
    assert await gateway.get_file_text(OWNER, REPO, "app/customers.py", base) != source
    assert await gateway.get_file_text(OWNER, REPO, "missing.py", head) is None
    assert await gateway.get_file_text(OWNER, REPO, "app/customers.py", "0" * 40) is None
    assert await gateway.get_tree_paths(OWNER, REPO, head) == ["app/customers.py"]

    archive = await gateway.download_tarball(OWNER, REPO, head)
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        assert tar.getnames() == [f"{OWNER}-{REPO}-{head[:7]}/app/customers.py"]

    token = await _token(control)
    auth = {"Authorization": f"token {token}"}
    as_json = (await control.get(f"/repos/{OWNER}/{REPO}/contents/app/customers.py?ref={head}", headers=auth)).json()
    assert as_json["encoding"] == "base64" and base64.b64decode(as_json["content"]).decode() == source
    listing = (await control.get(f"/repos/{OWNER}/{REPO}/contents/app?ref=main", headers=auth)).json()
    assert listing == [{"type": "file", "name": "customers.py", "path": "app/customers.py"}]
    tree = (await control.get(f"/repos/{OWNER}/{REPO}/git/trees/{head}", headers=auth)).json()
    assert [(e["path"], e["type"]) for e in tree["tree"]] == [("app", "tree")]
    assert (await control.get(f"/repos/{OWNER}/{REPO}/git/trees/{'f' * 40}", headers=auth)).status_code == 404
    assert (await control.get(f"/repos/{OWNER}/{REPO}/tarball/nope", headers=auth)).status_code == 404
    assert (await control.get(f"/_codeload/{OWNER}/{REPO}/legacy.tar.gz/{'f' * 40}")).status_code == 404
    redirect = await control.get(f"/repos/{OWNER}/{REPO}/tarball/main", headers=auth)
    assert redirect.status_code == 302 and redirect.headers["location"].endswith(f"/legacy.tar.gz/{base}")


async def test_refs_resolve_like_github(sim):
    app, control, receiver, gateway, created = sim
    sim_state: SimGitHub = app.state.sim
    repo = sim_state.repos[f"{OWNER}/{REPO}"]
    pr = repo.pulls[1]
    assert sim_state.resolve_ref(repo, None) == sim_state.resolve_ref(repo, "main") == pr.base_sha
    assert sim_state.resolve_ref(repo, pr.head_ref) == pr.head_sha
    assert sim_state.resolve_ref(repo, f"refs/heads/{pr.head_ref}") == pr.head_sha
    assert sim_state.resolve_ref(repo, pr.head_sha[:8]) == pr.head_sha
    assert sim_state.resolve_ref(repo, "deadbeefdeadbeef") is None
    assert sim_state.resolve_ref(repo, "no-such-branch") is None


async def test_pull_request_files_are_paginated_with_link_headers(settings):
    app, control, receiver = make_sim()
    head = {f"src/mod_{i:03}.py": f"value = {i}\n" for i in range(120)}
    created = await control.post("/_sim/pulls", json={"repo": "big", "title": "Many files", "head_files": head})
    assert created.status_code == 201
    gateway = github_clients(app_settings(settings), app).for_installation(INSTALLATION_ID)
    assert len(await gateway.list_pull_request_files(OWNER, "big", 1)) == 120

    auth = {"Authorization": f"token {await _token(control)}"}
    path = f"/repos/{OWNER}/big/pulls/1/files"
    first = await control.get(path, params={"per_page": 50}, headers=auth)
    assert (
        len(first.json()) == 50 and 'rel="next"' in first.headers["link"] and 'rel="prev"' not in first.headers["link"]
    )
    middle = await control.get(path, params={"per_page": 50, "page": 2}, headers=auth)
    assert {'rel="prev"', 'rel="next"', 'rel="first"', 'rel="last"'} <= {
        part.split("; ")[1] for part in middle.headers["link"].split(", ")
    }
    last = await control.get(path, params={"per_page": 50, "page": 3}, headers=auth)
    assert len(last.json()) == 20 and 'rel="next"' not in last.headers["link"]
    single = await control.get(path, params={"per_page": 500}, headers=auth)
    assert len(single.json()) == 100


async def test_check_runs_follow_github_rules_and_accumulate_annotations(sim):
    app, control, receiver, gateway, created = sim
    head = created["head_sha"]
    check_id = await gateway.create_check_run(
        OWNER,
        REPO,
        {"name": "DevSecOps AI Review", "head_sha": head, "status": "in_progress", "external_id": "run_1"},
    )
    annotation = {
        "path": "app/customers.py",
        "start_line": 18,
        "end_line": 18,
        "annotation_level": "warning",
        "message": "m",
    }
    output = {"title": "2 findings", "summary": "s", "annotations": [annotation]}
    await gateway.update_check_run(
        OWNER, REPO, check_id, {"status": "completed", "conclusion": "neutral", "output": output}
    )
    await gateway.update_check_run(OWNER, REPO, check_id, {"output": {**output, "annotations": [annotation]}})
    state = (await control.get(f"/_sim/pulls/{OWNER}/{REPO}/1")).json()
    (run,) = state["check_runs"]
    assert run["status"] == "completed" and run["conclusion"] == "neutral" and run["external_id"] == "run_1"
    assert len(run["annotations"]) == 2 and run["output"]["annotations_count"] == 2
    assert run["app"]["id"] == APP_ID and run["pull_requests"][0]["number"] == 1

    await gateway.update_check_run(OWNER, REPO, check_id, {"status": "in_progress"})
    assert app.state.sim.check_run(check_id)["conclusion"] is None

    invalid = [
        {"name": "x", "head_sha": "0" * 40},
        {"name": "", "head_sha": head},
        {"name": "x", "head_sha": head, "status": "completed"},
        {"name": "x", "head_sha": head, "status": "done"},
        {"name": "x", "head_sha": head, "conclusion": "great"},
        {"name": "x", "head_sha": head, "output": {"title": "t"}},
        {"name": "x", "head_sha": head, "output": {"title": "t", "summary": "x" * 65536}},
        {"name": "x", "head_sha": head, "output": {"title": "t", "summary": "s", "annotations": [annotation] * 51}},
        {"name": "x", "head_sha": head, "output": {"title": "t", "summary": "s", "annotations": [{"path": "a"}]}},
        {
            "name": "x",
            "head_sha": head,
            "output": {"title": "t", "summary": "s", "annotations": [{**annotation, "annotation_level": "info"}]},
        },
        {
            "name": "x",
            "head_sha": head,
            "output": {"title": "t", "summary": "s", "annotations": [{**annotation, "start_line": "18"}]},
        },
        {
            "name": "x",
            "head_sha": head,
            "output": {"title": "t", "summary": "s", "annotations": [{**annotation, "start_line": 19}]},
        },
        {"name": "x", "head_sha": head, "actions": [{"label": "l", "description": "d", "identifier": "i"}] * 4},
        {"name": "x", "head_sha": head, "actions": [{"label": "x" * 21, "description": "d", "identifier": "i"}]},
    ]
    for payload in invalid:
        with pytest.raises(RequestFailed) as failure:
            await gateway.create_check_run(OWNER, REPO, payload)
        assert failure.value.response.status_code == 422, payload
    with pytest.raises(RequestFailed) as missing:
        await gateway.update_check_run(OWNER, REPO, 1, {"status": "completed", "conclusion": "success"})
    assert missing.value.response.status_code == 404


async def test_reviews_validate_inline_positions_and_dismissals(sim):
    app, control, receiver, gateway, created = sim
    head = created["head_sha"]
    comment = {"path": "app/customers.py", "line": 18, "side": "RIGHT", "body": "SQL injection"}
    multi = {**comment, "start_line": 17, "start_side": "RIGHT"}
    review_id = await gateway.create_review(
        OWNER,
        REPO,
        1,
        {"commit_id": head, "event": "REQUEST_CHANGES", "body": "Please fix", "comments": [comment, multi]},
    )
    state = (await control.get(f"/_sim/pulls/{OWNER}/{REPO}/1")).json()
    (review,) = state["reviews"]
    assert review["id"] == review_id and review["state"] == "CHANGES_REQUESTED" and len(review["comments"]) == 2
    assert review["user"]["login"] == "devsecops-pr-review[bot]" and review["user"]["type"] == "Bot"

    for bad in (
        {**comment, "line": 1000},
        {**comment, "path": "README.md"},
        {**comment, "body": ""},
        {"path": "app/customers.py", "position": 3, "body": "legacy"},
        {**comment, "start_line": 18},
        {**comment, "side": "LEFT", "line": 999},
    ):
        with pytest.raises(RequestFailed) as failure:
            await gateway.create_review(
                OWNER, REPO, 1, {"commit_id": head, "event": "COMMENT", "body": "b", "comments": [bad]}
            )
        assert failure.value.response.status_code == 422, bad
    for payload in (
        {"event": "COMMENT", "body": ""},
        {"event": "MERGE", "body": "x"},
        {"event": "COMMENT", "body": "x", "commit_id": "f" * 40},
    ):
        with pytest.raises(RequestFailed):
            await gateway.create_review(OWNER, REPO, 1, payload)

    commented = await gateway.create_review(OWNER, REPO, 1, {"event": "COMMENT", "body": "fyi"})
    listed = await gateway.list_reviews(OWNER, REPO, 1)
    assert [(r["id"], r["state"]) for r in listed] == [(review_id, "CHANGES_REQUESTED"), (commented, "COMMENTED")]
    assert {r["user"]["login"] for r in listed} == {"devsecops-pr-review[bot]"}
    with pytest.raises(RequestFailed) as cannot:
        await gateway.dismiss_review(OWNER, REPO, 1, commented, "stale")
    assert cannot.value.response.status_code == 422
    await gateway.dismiss_review(OWNER, REPO, 1, review_id, "Superseded by a newer commit")
    assert [r["state"] for r in await gateway.list_reviews(OWNER, REPO, 1)] == ["DISMISSED", "COMMENTED"]
    dismissed = next(
        r for r in (await control.get(f"/_sim/pulls/{OWNER}/{REPO}/1")).json()["reviews"] if r["id"] == review_id
    )
    assert dismissed["state"] == "DISMISSED" and dismissed["dismissed"] == "Superseded by a newer commit"
    with pytest.raises(RequestFailed):
        await gateway.dismiss_review(OWNER, REPO, 1, 12345, "nope")
    auth = {"Authorization": f"token {await _token(control)}"}
    empty = await control.put(f"/repos/{OWNER}/{REPO}/pulls/1/reviews/{review_id}/dismissals", json={}, headers=auth)
    assert empty.status_code == 422
    second_page = await control.get(f"/repos/{OWNER}/{REPO}/pulls/1/reviews?per_page=1&page=2", headers=auth)
    assert [r["id"] for r in second_page.json()] == [commented]
    assert 'rel="prev"' in second_page.headers["link"] and 'rel="next"' not in second_page.headers["link"]
    assert (await control.get(f"/repos/{OWNER}/{REPO}/pulls/99/reviews", headers=auth)).status_code == 404


async def test_comments_and_collaborator_permissions(sim):
    app, control, receiver, gateway, created = sim
    comment_id = await gateway.create_issue_comment(OWNER, REPO, 1, "Approval recorded")
    (comment,) = (await control.get(f"/_sim/pulls/{OWNER}/{REPO}/1")).json()["comments"]
    assert comment["id"] == comment_id and comment["user"]["type"] == "Bot"
    with pytest.raises(RequestFailed):
        await gateway.create_issue_comment(OWNER, REPO, 1, "  ")
    with pytest.raises(RequestFailed):
        await gateway.create_issue_comment(OWNER, REPO, 1, "x" * 65537)
    assert await gateway.get_permission(OWNER, REPO, "sim-maintainer") == "admin"
    assert await gateway.get_permission(OWNER, REPO, "sim-contributor") == "read"
    assert await gateway.get_permission(OWNER, REPO, "someone-else") == "read"
    assert await gateway.get_permission(OWNER, "missing-repo", "sim-maintainer") == "none"
    repo = app.state.sim.repos[f"{OWNER}/{REPO}"]
    repo.private = True
    repo.permissions["helper"] = "maintain"
    assert await gateway.get_permission(OWNER, REPO, "someone-else") == "none"
    auth = {"Authorization": f"token {await _token(control)}"}
    helper = (await control.get(f"/repos/{OWNER}/{REPO}/collaborators/helper/permission", headers=auth)).json()
    assert helper["permission"] == "write" and helper["role_name"] == "maintain"


def test_diff_hunks_track_both_sides():
    patch = "@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n\\ No newline at end of file\n@@ -10 +10,2 @@\n x\n+y"
    (right1, left1), (right2, left2) = diff_hunks(patch)
    assert right1 == {1, 2, 3} and left1 == {1, 2, 3}
    assert right2 == {10, 11} and left2 == {10}
    assert diff_hunks("no hunk header") == []


# ---------------------------------------------------------------------- simulated users


async def test_push_comment_and_check_run_buttons_send_webhooks(sim):
    app, control, receiver, gateway, created = sim
    pushed = (await control.post(f"/_sim/pulls/{OWNER}/{REPO}/1/push")).json()
    event, payload = receiver.events[-1]
    assert event == "pull_request" and payload["action"] == "synchronize"
    assert payload["before"] == created["head_sha"] and payload["after"] == pushed["head_sha"]
    files = await gateway.list_pull_request_files(OWNER, REPO, 1)
    assert {f["filename"] for f in files} == {"CHANGELOG.md", "app/customers.py"}
    custom = await control.post(
        f"/_sim/pulls/{OWNER}/{REPO}/1/push", json={"files": {"CHANGELOG.md": None, "app/new.py": "x = 1\n"}}
    )
    assert custom.status_code == 200
    assert {f["filename"] for f in await gateway.list_pull_request_files(OWNER, REPO, 1)} == {
        "app/customers.py",
        "app/new.py",
    }
    assert (await control.post(f"/_sim/pulls/{OWNER}/{REPO}/1/push", json={"files": {"../x": "1"}})).status_code == 422

    await control.post(f"/_sim/pulls/{OWNER}/{REPO}/1/comments", json={"body": "/ai-review approve"})
    event, payload = receiver.events[-1]
    assert event == "issue_comment" and payload["action"] == "created"
    assert payload["comment"]["body"] == "/ai-review approve" and payload["comment"]["user"]["type"] == "User"
    assert payload["comment"]["user"]["login"] == "sim-maintainer" and "pull_request" in payload["issue"]
    assert payload["issue"]["number"] == 1

    head = (await gateway.get_pull_request(OWNER, REPO, 1))["head"]["sha"]
    actions = [{"label": "Publish review", "description": "Publish the review as proposed", "identifier": "publish"}]
    check_id = await gateway.create_check_run(
        OWNER,
        REPO,
        {
            "name": "DevSecOps AI Review",
            "head_sha": head,
            "conclusion": "action_required",
            "output": {"title": "Awaiting maintainer approval", "summary": "s"},
            "actions": actions,
        },
    )
    pressed = await control.post(f"/_sim/check-runs/{check_id}/actions/publish")
    assert pressed.json()["delivery"]["ok"]
    event, payload = receiver.events[-1]
    assert event == "check_run" and payload["action"] == "requested_action"
    assert payload["requested_action"] == {"identifier": "publish"} and payload["sender"]["login"] == "sim-maintainer"
    assert payload["check_run"]["id"] == check_id and payload["check_run"]["app"]["id"] == APP_ID
    assert (await control.post(f"/_sim/check-runs/{check_id}/actions/merge")).status_code == 422
    assert (await control.post("/_sim/check-runs/1/actions/publish")).status_code == 404

    await control.post(f"/_sim/check-runs/{check_id}/rerequest")
    event, payload = receiver.events[-1]
    assert payload["action"] == "rerequested" and payload["check_run"]["pull_requests"][0]["number"] == 1
    assert payload["check_run"]["head_sha"] == head
    waiting = (await control.get("/_sim/check-runs", params={"conclusion": "action_required"})).json()
    assert [run["id"] for run in waiting] == [check_id] and waiting[0]["repository"] == f"{OWNER}/{REPO}"
    assert (await control.get("/_sim/check-runs", params={"status": "queued"})).json() == []


async def test_failed_deliveries_are_recorded_and_redelivered_with_the_same_guid(settings):
    app, control, receiver = make_sim()
    receiver.error = httpx.ConnectError("connection refused")
    created = (await control.post("/_sim/pulls", json={"case": REPO})).json()
    delivery = created["delivery"]
    assert not delivery["ok"] and delivery["status_code"] is None and "ConnectError" in delivery["outcome"]
    receiver.error = None
    again = (await control.post(f"/_sim/deliveries/{delivery['guid']}/redeliver")).json()["delivery"]
    assert again["ok"] and again["guid"] == delivery["guid"] and again["attempts"] == 2
    assert receiver.requests[0].headers["X-GitHub-Delivery"] == delivery["guid"]
    assert (await control.get("/_sim/deliveries")).json()[0]["guid"] == delivery["guid"]
    assert (await control.post("/_sim/deliveries/nope/redeliver")).status_code == 404


async def test_delivery_outcome_parsing():
    from prreview.devtools.github_sim.store import Delivery

    def outcome(response: str) -> str:
        return Delivery("g", "ping", None, {}, status_code=500, response=response).outcome

    assert outcome('{"detail": "invalid signature"}') == "invalid signature"
    assert outcome("Internal Server Error") == "Internal Server Error"
    assert outcome("[1]") == ""


# ---------------------------------------------------------------------- UI and safety rails


async def test_ui_lists_cases_and_escapes_everything_the_app_publishes(sim):
    app, control, receiver, gateway, created = sim
    index = await control.get("/")
    assert index.status_code == 200 and "py-sqli-001" in index.text and "rt-approve-giftcard-race" in index.text
    assert f"{OWNER}/{REPO}#1" in index.text
    assert "default-src 'none'" in index.headers["content-security-policy"]
    assert index.headers["x-frame-options"] == "DENY" and index.headers["cache-control"] == "no-store"

    head = created["head_sha"]
    hostile = '<script>alert("x")</script><img src=x onerror=alert(1)>'
    check_id = await gateway.create_check_run(
        OWNER,
        REPO,
        {
            "name": "DevSecOps AI Review",
            "head_sha": head,
            "details_url": "javascript:alert(1)",
            "conclusion": "action_required",
            "output": {
                "title": hostile,
                "summary": hostile,
                "annotations": [
                    {
                        "path": "app/customers.py",
                        "start_line": 17,
                        "end_line": 18,
                        "annotation_level": "failure",
                        "title": hostile,
                        "message": hostile,
                    }
                ],
            },
            "actions": [{"label": "Publish review", "description": hostile[:40], "identifier": "a/../b"}],
        },
    )
    await gateway.create_review(
        OWNER,
        REPO,
        1,
        {
            "event": "COMMENT",
            "body": hostile,
            "comments": [{"path": "app/customers.py", "line": 18, "start_line": 17, "side": "RIGHT", "body": hostile}],
        },
    )
    await gateway.create_issue_comment(OWNER, REPO, 1, hostile)
    page = await control.get(f"/{OWNER}/{REPO}/pull/1")
    assert page.status_code == 200
    assert "<script>" not in page.text and "<img" not in page.text and 'href="javascript:' not in page.text
    assert page.text.count("&lt;script&gt;") >= 5
    assert f"/ui/check-runs/{check_id}/actions/a%2F..%2Fb" in page.text
    assert "app/customers.py:17-18" in page.text and 'http-equiv="refresh"' not in page.text

    await gateway.update_check_run(
        OWNER, REPO, check_id, {"details_url": "http://localhost:8000/runs/run_1", "conclusion": "failure"}
    )
    page = await control.get(f"/{OWNER}/{REPO}/pull/1")
    assert 'href="http://localhost:8000/runs/run_1"' in page.text


async def test_ui_forms_drive_the_simulator(settings):
    app, control, receiver = make_sim()
    opened = await control.post("/ui/pulls", data={"case": REPO})
    assert opened.status_code == 303 and opened.headers["location"] == f"/{OWNER}/{REPO}/pull/1"
    page = await control.get(opened.headers["location"])
    assert 'http-equiv="refresh"' in page.text, "the page waits for the app after an action"

    gateway = github_clients(app_settings(settings), app).for_installation(INSTALLATION_ID)
    head = (await gateway.get_pull_request(OWNER, REPO, 1))["head"]["sha"]
    check_id = await gateway.create_check_run(
        OWNER,
        REPO,
        {
            "name": "review",
            "head_sha": head,
            "conclusion": "action_required",
            "output": {"title": "Awaiting maintainer approval", "summary": "s"},
            "actions": [{"label": "Publish review", "description": "d", "identifier": "publish"}],
        },
    )
    assert 'http-equiv="refresh"' not in (await control.get(f"/{OWNER}/{REPO}/pull/1")).text

    pressed = await control.post(f"/ui/check-runs/{check_id}/actions/publish")
    assert pressed.status_code == 303 and pressed.headers["location"] == f"/{OWNER}/{REPO}/pull/1"
    assert receiver.events[-1][1]["requested_action"] == {"identifier": "publish"}
    assert 'http-equiv="refresh"' in (await control.get(f"/{OWNER}/{REPO}/pull/1")).text

    commented = await control.post(f"/ui/pulls/{OWNER}/{REPO}/1/comments", data={"body": "/ai-review help"})
    assert commented.status_code == 303 and receiver.events[-1][0] == "issue_comment"
    rerun = await control.post(f"/ui/check-runs/{check_id}/rerequest")
    assert rerun.status_code == 303 and receiver.events[-1][1]["action"] == "rerequested"
    pushed = await control.post(f"/ui/pulls/{OWNER}/{REPO}/1/push")
    assert pushed.status_code == 303 and receiver.events[-1][1]["action"] == "synchronize"
    guid = app.state.sim.deliveries[0].guid
    again = await control.post(f"/ui/deliveries/{guid}/redeliver")
    assert again.status_code == 303 and again.headers["location"] == f"/{OWNER}/{REPO}/pull/1"

    missing = await control.post("/ui/pulls", data={"case": "nope"})
    assert missing.status_code == 404 and "Unknown case" in missing.text and "<html" in missing.text
    app.state.sim.pull_meta[(f"{OWNER}/{REPO}", 1)].last_action_at = app.state.sim.pull_meta[
        (f"{OWNER}/{REPO}", 1)
    ].created_at.replace(year=2000)
    assert 'http-equiv="refresh"' not in (await control.get(f"/{OWNER}/{REPO}/pull/1")).text


async def test_ui_redeliver_without_pull_request_goes_home(settings):
    app, control, receiver = make_sim()
    from prreview.devtools.github_sim.store import Delivery

    app.state.sim.record_delivery(Delivery("g-1", "ping", None, {"zen": "z"}))
    response = await control.post("/ui/deliveries/g-1/redeliver")
    assert response.status_code == 303 and response.headers["location"] == "/"
    assert receiver.events[-1][0] == "ping"
    assert "No pull requests yet" in (await control.get("/")).text


async def test_foreign_hosts_and_cross_site_writes_are_rejected(sim):
    app, control, *_ = sim
    assert (await control.get("/", headers={"Host": "evil.example"})).status_code == 400
    cross = await control.post("/_sim/pulls", json={"case": REPO}, headers={"Sec-Fetch-Site": "cross-site"})
    assert cross.status_code == 403
    sibling = await control.post("/ui/pulls", data={"case": REPO}, headers={"Sec-Fetch-Site": "same-site"})
    assert sibling.status_code == 403
    foreign = await control.post("/ui/pulls", data={"case": REPO}, headers={"Origin": "http://localhost:8000"})
    assert foreign.status_code == 403
    same = await control.post(
        "/ui/pulls", data={"case": REPO}, headers={"Origin": "http://github-sim:9000", "Sec-Fetch-Site": "same-origin"}
    )
    assert same.status_code == 303
    assert (await control.get("/", headers={"Sec-Fetch-Site": "cross-site"})).status_code == 200


def test_sim_settings_from_environment(monkeypatch):
    monkeypatch.setenv("PRREVIEW_GITHUB_WEBHOOK_SECRET", "from-env")
    monkeypatch.setenv("PRREVIEW_GITHUB_APP_ID", "77")
    monkeypatch.setenv("PRREVIEW_SIM_OWNER", "octo")
    monkeypatch.setenv("PRREVIEW_SIM_ALLOWED_HOSTS", "a, b,")
    monkeypatch.setenv("PRREVIEW_SIM_DATASETS", "x, y")
    from prreview.devtools.github_sim import SimSettings

    loaded = SimSettings(_env_file=None)  # type: ignore[call-arg]
    assert loaded.webhook_secret.get_secret_value() == "from-env" and loaded.app_id == 77 and loaded.owner == "octo"
    assert loaded.allowed_host_list == ["a", "b"] and [str(p) for p in loaded.dataset_dirs] == ["x", "y"]


def test_sim_errors_carry_github_shapes():
    error = SimError(422, "Validation Failed", ["x"])
    assert (error.status, error.message, error.errors) == (422, "Validation Failed", ["x"])


async def test_store_lookups_and_review_hooks(sim):
    app, control, receiver, gateway, created = sim
    store: SimGitHub = app.state.sim
    with pytest.raises(SimError):
        store.comment(1)
    with pytest.raises(SimError):
        store.check_run(1)
    store.touch("nobody/nothing", 1)
    seen: list[tuple[str, str, int]] = []
    store.after_review_hooks.append(lambda owner, repo, number: seen.append((owner, repo, number)))
    await gateway.create_review(OWNER, REPO, 1, {"event": "COMMENT", "body": "x"})
    assert seen == [(OWNER, REPO, 1)]


def test_simulator_lifespan_closes_its_own_webhook_client():
    from fastapi.testclient import TestClient

    from prreview.devtools.github_sim import create_sim_app

    app = create_sim_app(sim_settings())
    with TestClient(app, base_url="http://localhost:9000") as client:
        assert client.get("/healthz").status_code == 200
        sender_client = app.state.service.sender.client
    assert sender_client.is_closed
