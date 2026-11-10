"""In-memory GitHub for the simulator.

``SimGitHub`` extends ``FakeGitHub`` (repositories, snapshots, pull requests, synthesised patches and
tarballs) with what the REST emulation needs: realistic SHAs and ids, REST-shaped JSON, GitHub's
validation rules for check runs and reviews, installation tokens and the webhook delivery log.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import itertools
import json
import re
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from prreview.devtools.github_sim.cases import validate_snapshot
from prreview.devtools.github_sim.config import SimSettings
from prreview.github.fake import REVIEW_STATES, FakeGitHub, FakePullRequest, FakeRepo, _patch

DEFAULT_BRANCH = "main"
TOKEN_TTL = timedelta(hours=1)
MAX_DELIVERIES = 200
CHECK_STATUSES = frozenset({"queued", "in_progress", "completed", "waiting", "requested", "pending"})
CHECK_CONCLUSIONS = frozenset(
    {"action_required", "cancelled", "failure", "neutral", "success", "skipped", "stale", "timed_out"}
)
ANNOTATION_LEVELS = frozenset({"notice", "warning", "failure"})
ANNOTATION_FIELDS = ("path", "start_line", "end_line", "annotation_level", "message")
# role_name -> the legacy "permission" field of the collaborator permission endpoint
LEGACY_PERMISSION = {
    "admin": "admin",
    "maintain": "write",
    "write": "write",
    "triage": "read",
    "read": "read",
    "none": "none",
}
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")


class SimError(Exception):
    """An error answered like GitHub does: status code, message and optional validation errors."""

    def __init__(self, status: int, message: str, errors: list[Any] | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.message = message
        self.errors = errors or []


def utcnow() -> datetime:
    return datetime.now(UTC)


def iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def stable_id(value: str) -> int:
    return int(hashlib.sha256(value.encode()).hexdigest()[:12], 16)


def git_blob_sha(content: str) -> str:
    data = content.encode()
    return hashlib.sha1(b"blob %d\x00" % len(data) + data, usedforsecurity=False).hexdigest()


def diff_hunks(patch: str) -> list[tuple[set[int], set[int]]]:
    """Per hunk: the head (RIGHT) and base (LEFT) line numbers a review comment may target."""
    hunks: list[tuple[set[int], set[int]]] = []
    old = new = 0
    for raw in patch.splitlines():
        match = _HUNK_RE.match(raw)
        if match:
            old, new = int(match.group(1)), int(match.group(2))
            hunks.append((set(), set()))
            continue
        if not hunks or raw.startswith("\\"):
            continue
        right, left = hunks[-1]
        if raw.startswith("+"):
            right.add(new)
            new += 1
        elif raw.startswith("-"):
            left.add(old)
            old += 1
        else:
            right.add(new)
            left.add(old)
            new += 1
            old += 1
    return hunks


@dataclass
class PullMeta:
    case_id: str | None
    commits: list[str]
    created_at: datetime
    updated_at: datetime
    last_action_at: datetime


@dataclass
class Delivery:
    guid: str
    event: str
    action: str | None
    payload: dict[str, Any]
    repo: str | None = None
    number: int | None = None
    status_code: int | None = None
    response: str = ""
    error: str | None = None
    delivered_at: str = ""
    duration_ms: int = 0
    attempts: int = 0

    @property
    def ok(self) -> bool:
        return self.status_code is not None and 200 <= self.status_code < 300

    @property
    def outcome(self) -> str:
        """The api's answer (``{"status": ...}``), its error detail or the transport error."""
        if self.error:
            return self.error
        try:
            data = json.loads(self.response)
        except ValueError:
            return self.response[:200]
        if isinstance(data, dict):
            return str(data.get("status") or data.get("detail") or "")
        return ""

    def summary(self) -> dict[str, Any]:
        return {
            "guid": self.guid,
            "event": self.event,
            "action": self.action,
            "repo": self.repo,
            "number": self.number,
            "status_code": self.status_code,
            "ok": self.ok,
            "outcome": self.outcome,
            "delivered_at": self.delivered_at,
            "duration_ms": self.duration_ms,
            "attempts": self.attempts,
        }


class SimGitHub(FakeGitHub):
    def __init__(self, settings: SimSettings) -> None:
        super().__init__()
        # Seeded from the clock so ids stay unique across simulator restarts: a run the app stored
        # before a restart can never match a newer check run id.
        self._ids = itertools.count(int(time.time() * 1000))
        self.settings = settings
        self.branches: dict[str, str] = {}
        self.pull_meta: dict[tuple[str, int], PullMeta] = {}
        self.deliveries: list[Delivery] = []
        secret = settings.webhook_secret.get_secret_value().encode()
        self._token_key = hashlib.sha256(b"prreview-sim-installation-token\x00" + secret).digest()

    # ------------------------------------------------------------------ identities and URLs
    @property
    def bot_login(self) -> str:
        return f"{self.settings.app_slug}[bot]"

    def user_json(self, login: str, *, kind: str = "User") -> dict[str, Any]:
        return {"login": login, "id": stable_id(login) % 10**8, "type": kind}

    def bot_json(self) -> dict[str, Any]:
        return self.user_json(self.bot_login, kind="Bot")

    def installation_json(self) -> dict[str, Any]:
        return {"id": self.settings.installation_id}

    def pull_url(self, full_name: str, number: int) -> str:
        return f"{self.settings.public_url.rstrip('/')}/{full_name}/pull/{number}"

    # ------------------------------------------------------------------ lookups
    def repo_or_404(self, owner: str, name: str) -> FakeRepo:
        repo = self.repos.get(f"{owner}/{name}")
        if repo is None:
            raise SimError(404, "Not Found")
        return repo

    def pull(self, owner: str, name: str, number: int) -> tuple[FakeRepo, FakePullRequest]:
        repo = self.repo_or_404(owner, name)
        pr = repo.pulls.get(number)
        if pr is None:
            raise SimError(404, "Not Found")
        return repo, pr

    def meta(self, full_name: str, number: int) -> PullMeta:
        return self.pull_meta[(full_name, number)]

    def check_run(self, check_run_id: int) -> dict[str, Any]:
        record = self.check_runs.get(check_run_id)
        if record is None:
            raise SimError(404, "Not Found")
        return record

    def comment(self, comment_id: int) -> dict[str, Any]:
        for record in self.comments:
            if record["id"] == comment_id:
                return record
        raise SimError(404, "Not Found")

    def delivery(self, guid: str) -> Delivery:
        for delivery in self.deliveries:
            if delivery.guid == guid:
                return delivery
        raise SimError(404, "Not Found")

    def record_delivery(self, delivery: Delivery) -> None:
        self.deliveries.append(delivery)
        del self.deliveries[:-MAX_DELIVERIES]

    def resolve_ref(self, repo: FakeRepo, ref: str | None) -> str | None:
        """A commit SHA (full or abbreviated), branch name or ``HEAD`` -> full SHA."""
        full_name = f"{repo.owner}/{repo.name}"
        if not ref or ref in ("HEAD", DEFAULT_BRANCH, f"refs/heads/{DEFAULT_BRANCH}"):
            return self.branches.get(full_name)
        if ref in repo.snapshots:
            return ref
        for pr in repo.pulls.values():
            if ref in (pr.head_ref, f"refs/heads/{pr.head_ref}"):
                return pr.head_sha
        if len(ref) >= 7 and re.fullmatch(r"[0-9a-f]+", ref):
            matches = [sha for sha in repo.snapshots if sha.startswith(ref)]
            if len(matches) == 1:
                return matches[0]
        return None

    def pulls_for_sha(self, full_name: str, sha: str) -> list[int]:
        return sorted(n for (name, n), meta in self.pull_meta.items() if name == full_name and sha in meta.commits)

    # ------------------------------------------------------------------ repository writes (simulated users)
    def new_sha(self) -> str:
        return hashlib.sha1(uuid.uuid4().bytes, usedforsecurity=False).hexdigest()

    def commit(self, repo: FakeRepo, files: dict[str, str]) -> str:
        sha = self.new_sha()
        repo.snapshots[sha] = dict(files)
        return sha

    def ensure_repo(self, name: str) -> FakeRepo:
        repo = self.repos.get(f"{self.settings.owner}/{name}")
        if repo is None:
            repo = self.add_repo(self.settings.owner, name, private=False)
            repo.permissions.update({self.settings.maintainer: "admin", self.settings.contributor: "read"})
        return repo

    def open_pull_request(
        self,
        *,
        repo_name: str,
        title: str,
        body: str,
        base_files: dict[str, str],
        head_files: dict[str, str],
        case_id: str | None = None,
    ) -> FakePullRequest:
        repo = self.ensure_repo(repo_name)
        full_name = f"{repo.owner}/{repo.name}"
        base_sha = self.branches.get(full_name)
        if base_sha is None or repo.snapshots.get(base_sha) != base_files:
            base_sha = self.commit(repo, base_files)
            self.branches[full_name] = base_sha
        number = max(repo.pulls, default=0) + 1
        pr = FakePullRequest(
            number=number,
            base_sha=base_sha,
            head_sha=self.commit(repo, head_files),
            base_ref=DEFAULT_BRANCH,
            head_ref=f"sim/{case_id or 'change'}-{number}",
            title=title,
            body=body,
            author=self.settings.contributor,
        )
        repo.pulls[number] = pr
        now = utcnow()
        self.pull_meta[(full_name, number)] = PullMeta(case_id, [pr.head_sha], now, now, now)
        return pr

    def push_commit(
        self, owner: str, name: str, number: int, files: dict[str, str | None] | None = None
    ) -> tuple[str, str]:
        """New head commit: apply ``files`` (``None`` deletes) or append a line to CHANGELOG.md."""
        repo, pr = self.pull(owner, name, number)
        meta = self.meta(f"{owner}/{name}", number)
        head = dict(repo.snapshots[pr.head_sha])
        if files:
            for path, content in files.items():
                if content is None:
                    head.pop(path, None)
                else:
                    head[path] = content
        else:
            head["CHANGELOG.md"] = head.get("CHANGELOG.md", "") + f"- simulated commit {len(meta.commits) + 1}\n"
        try:
            validate_snapshot(head)
        except ValueError as exc:
            raise SimError(422, "Validation Failed", [str(exc)]) from exc
        before = pr.head_sha
        pr.head_sha = self.commit(repo, head)
        meta.commits.append(pr.head_sha)
        meta.updated_at = meta.last_action_at = utcnow()
        return before, pr.head_sha

    def touch(self, full_name: str, number: int) -> None:
        meta = self.pull_meta.get((full_name, number))
        if meta is not None:
            meta.last_action_at = utcnow()

    def add_comment(self, owner: str, name: str, number: int, body: str, user: dict[str, Any]) -> int:
        self.pull(owner, name, number)
        if not isinstance(body, str) or not body.strip():
            raise SimError(422, "Validation Failed", [{"resource": "IssueComment", "code": "missing_field"}])
        if len(body) > 65536:
            raise SimError(422, "Validation Failed", ["body is too long (maximum is 65536 characters)"])
        comment_id = next(self._ids)
        self.comments.append(
            {
                "id": comment_id,
                "repo": f"{owner}/{name}",
                "number": number,
                "body": body,
                "user": user,
                "created_at": iso(utcnow()),
            }
        )
        return comment_id

    # ------------------------------------------------------------------ installation tokens
    def issue_token(self, installation_id: int) -> tuple[str, datetime]:
        """Stateless HMAC tokens: they stay valid across simulator restarts (githubkit caches them)."""
        expires = utcnow().replace(microsecond=0) + TOKEN_TTL
        expiry = int(expires.timestamp())
        mac = hmac.new(self._token_key, f"{installation_id}.{expiry}".encode(), hashlib.sha256).hexdigest()[:32]
        return f"ghs_sim_{installation_id}_{expiry}_{mac}", expires

    def verify_token(self, token: str) -> int | None:
        parts = token.split("_")
        if len(parts) != 5 or parts[:2] != ["ghs", "sim"]:
            return None
        try:
            installation_id, expiry = int(parts[2]), int(parts[3])
        except ValueError:
            return None
        expected = hmac.new(self._token_key, f"{installation_id}.{expiry}".encode(), hashlib.sha256).hexdigest()[:32]
        if not hmac.compare_digest(expected, parts[4]) or expiry < time.time():
            return None
        return installation_id

    # ------------------------------------------------------------------ REST-shaped JSON
    def _repo_json(self, repo: FakeRepo) -> dict[str, Any]:
        data = super()._repo_json(repo)
        data.update(
            {
                "owner": self.user_json(repo.owner, kind="Organization"),
                "html_url": f"{self.settings.public_url.rstrip('/')}/{repo.owner}/{repo.name}",
                "default_branch": DEFAULT_BRANCH,
                "visibility": "private" if repo.private else "public",
                "fork": False,
            }
        )
        return data

    def _pr_json(self, repo: FakeRepo, pr: FakePullRequest) -> dict[str, Any]:
        data = super()._pr_json(repo, pr)
        full_name = f"{repo.owner}/{repo.name}"
        meta = self.pull_meta.get((full_name, pr.number))
        created = iso(meta.created_at) if meta else None
        data.update(
            {
                "id": stable_id(f"{full_name}#{pr.number}") % 10**9,
                "html_url": self.pull_url(full_name, pr.number),
                "user": self.user_json(pr.author),
                "author_association": "CONTRIBUTOR",
                "created_at": created,
                "updated_at": iso(meta.updated_at) if meta else created,
                "merged": False,
                "commits": len(meta.commits) if meta else 1,
            }
        )
        owner = self.user_json(repo.owner, kind="Organization")
        data["head"].update({"label": f"{repo.owner}:{pr.head_ref}", "user": owner})
        data["base"].update({"label": f"{repo.owner}:{pr.base_ref}", "user": owner})
        return data

    def repo_json(self, repo: FakeRepo) -> dict[str, Any]:
        return self._repo_json(repo)

    def pull_json(self, owner: str, name: str, number: int) -> dict[str, Any]:
        repo, pr = self.pull(owner, name, number)
        return self._pr_json(repo, pr)

    def check_run_json(self, record: dict[str, Any], *, details: bool = False) -> dict[str, Any]:
        full_name = record["repo"]
        pulls = self.pulls_for_sha(full_name, record["head_sha"])
        repo = self.repos[full_name]
        html_url = (
            f"{self.pull_url(full_name, pulls[-1])}#check-run-{record['id']}"
            if pulls
            else f"{self.settings.public_url.rstrip('/')}/{full_name}"
        )
        data: dict[str, Any] = {
            "id": record["id"],
            "name": record["name"],
            "head_sha": record["head_sha"],
            "external_id": record["external_id"],
            "details_url": record["details_url"],
            "html_url": html_url,
            "status": record["status"],
            "conclusion": record["conclusion"],
            "started_at": record["started_at"],
            "completed_at": record["completed_at"],
            "output": {**record["output"], "annotations_count": len(record["annotations"])},
            "app": {"id": record["app_id"], "slug": self.settings.app_slug, "name": self.settings.app_slug},
            "pull_requests": [
                {
                    "number": number,
                    "head": {"sha": repo.pulls[number].head_sha, "ref": repo.pulls[number].head_ref},
                    "base": {"sha": repo.pulls[number].base_sha, "ref": repo.pulls[number].base_ref},
                }
                for number in pulls
            ],
        }
        if details:
            data.update({"repository": full_name, "annotations": record["annotations"], "actions": record["actions"]})
        return data

    def review_json(self, record: dict[str, Any], *, details: bool = False) -> dict[str, Any]:
        data: dict[str, Any] = {
            "id": record["id"],
            "user": record["user"],
            "body": record["body"],
            "state": record["state"],
            "commit_id": record["commit_id"],
            "submitted_at": record["submitted_at"],
            "html_url": f"{self.pull_url(record['repo'], record['number'])}#review-{record['id']}",
        }
        if details:
            data.update({"event": record["event"], "comments": record["comments"], "dismissed": record["dismissed"]})
        return data

    def reviews_json(self, owner: str, name: str, number: int) -> list[dict[str, Any]]:
        self.pull(owner, name, number)
        return [
            self.review_json(record)
            for record in self.reviews
            if record["repo"] == f"{owner}/{name}" and record["number"] == number
        ]

    def comment_json(self, record: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": record["id"],
            "body": record["body"],
            "user": record["user"],
            "created_at": record["created_at"],
            "html_url": f"{self.pull_url(record['repo'], record['number'])}#comment-{record['id']}",
        }

    def permission_json(self, owner: str, name: str, username: str) -> dict[str, Any]:
        repo = self.repo_or_404(owner, name)
        role = repo.permissions.get(username) or ("none" if repo.private else "read")
        return {"permission": LEGACY_PERMISSION.get(role, "none"), "role_name": role, "user": self.user_json(username)}

    def tree_json(self, repo: FakeRepo, sha: str, *, recursive: bool) -> dict[str, Any]:
        entries: dict[str, dict[str, Any]] = {}
        for path, content in repo.snapshots[sha].items():
            parts = path.split("/")
            for depth in range(1, len(parts)):
                directory = "/".join(parts[:depth])
                entries.setdefault(
                    directory,
                    {
                        "path": directory,
                        "mode": "040000",
                        "type": "tree",
                        "sha": hashlib.sha1(f"{sha}:{directory}".encode(), usedforsecurity=False).hexdigest(),
                    },
                )
            entries[path] = {
                "path": path,
                "mode": "100644",
                "type": "blob",
                "sha": git_blob_sha(content),
                "size": len(content.encode()),
            }
        tree = [entry for key, entry in sorted(entries.items()) if recursive or "/" not in key]
        return {"sha": sha, "tree": tree, "truncated": False}

    def contents(self, repo: FakeRepo, path: str, sha: str) -> str | list[dict[str, Any]] | None:
        """File text, a directory listing or None."""
        files = repo.snapshots[sha]
        if path in files:
            return files[path]
        prefix = path.strip("/") + "/"
        children: dict[str, dict[str, Any]] = {}
        for candidate in files:
            if candidate.startswith(prefix):
                name = candidate[len(prefix) :].split("/", 1)[0]
                child = prefix + name
                kind = "file" if child in files else "dir"
                children[name] = {"type": kind, "name": name, "path": child}
        return [children[name] for name in sorted(children)] if children else None

    @staticmethod
    def file_json(path: str, content: str) -> dict[str, Any]:
        raw = base64.b64encode(content.encode()).decode()
        return {
            "type": "file",
            "encoding": "base64",
            "size": len(content.encode()),
            "name": path.rsplit("/", 1)[-1],
            "path": path,
            "sha": git_blob_sha(content),
            "content": "\n".join(raw[i : i + 60] for i in range(0, len(raw), 60)) + "\n",
        }

    def diff_files(self, repo: FakeRepo, base_sha: str, head_sha: str) -> list[dict[str, Any]]:
        base, head = repo.snapshots[base_sha], repo.snapshots[head_sha]
        out: list[dict[str, Any]] = []
        for path in sorted(set(base) | set(head)):
            before, after = base.get(path), head.get(path)
            if before == after:
                continue
            patch, adds, dels = _patch(before or "", after or "")
            out.append(
                {
                    "sha": git_blob_sha(after or ""),
                    "filename": path,
                    "status": "added" if before is None else "removed" if after is None else "modified",
                    "additions": adds,
                    "deletions": dels,
                    "changes": adds + dels,
                    "patch": patch,
                }
            )
        return out

    # ------------------------------------------------------------------ gateway API (the app's writes)
    async def list_pull_request_files(self, owner: str, repo: str, number: int) -> list[dict[str, Any]]:
        repo_obj, pr = self.pull(owner, repo, number)
        return self.diff_files(repo_obj, pr.base_sha, pr.head_sha)

    async def create_check_run(self, owner: str, repo: str, payload: dict[str, Any]) -> int:
        repo_obj = self.repo_or_404(owner, repo)
        errors = []
        if not isinstance(payload.get("name"), str) or not payload["name"]:
            errors.append("name is missing")
        head_sha = payload.get("head_sha")
        if not isinstance(head_sha, str) or head_sha not in repo_obj.snapshots:
            errors.append(f"No commit found for SHA: {head_sha}")
        _validate_check_payload(payload, errors)
        now = iso(utcnow())
        record: dict[str, Any] = {
            "id": next(self._ids),
            "repo": f"{owner}/{repo}",
            "name": payload["name"],
            "head_sha": head_sha,
            "external_id": "",
            "details_url": None,
            "status": "queued",
            "conclusion": None,
            "started_at": now,
            "completed_at": None,
            "output": {"title": None, "summary": None, "text": None},
            "annotations": [],
            "actions": [],
            "app_id": self.settings.app_id,
        }
        _apply_check_patch(record, payload, now)
        self.check_runs[record["id"]] = record
        return record["id"]

    async def update_check_run(self, owner: str, repo: str, check_run_id: int, payload: dict[str, Any]) -> None:
        record = self.check_runs.get(check_run_id)
        if record is None or record["repo"] != f"{owner}/{repo}":
            raise SimError(404, "Not Found")
        _validate_check_payload(payload, [])
        _apply_check_patch(record, payload, iso(utcnow()))

    async def create_review(self, owner: str, repo: str, number: int, payload: dict[str, Any]) -> int:
        repo_obj, pr = self.pull(owner, repo, number)
        event = payload.get("event")
        body = payload.get("body") or ""
        errors: list[Any] = []
        if event is not None and event not in REVIEW_STATES:
            errors.append(f"event {event!r} is not one of APPROVE, REQUEST_CHANGES, COMMENT")
        if event in ("REQUEST_CHANGES", "COMMENT") and not str(body).strip():
            errors.append(f"body is required for {event} reviews")
        commit_id = payload.get("commit_id") or pr.head_sha
        meta = self.meta(f"{owner}/{repo}", number)
        if commit_id not in meta.commits:
            raise SimError(422, "Unprocessable Entity", [f"commit_id {commit_id} is not part of the pull request"])
        hunks = {f["filename"]: diff_hunks(f["patch"]) for f in self.diff_files(repo_obj, pr.base_sha, commit_id)}
        comments = []
        for raw in payload.get("comments") or []:
            error = _comment_error(raw, hunks)
            if error:
                errors.append(error)
            else:
                comments.append({"id": next(self._ids), **raw})
        if errors:
            raise SimError(422, "Unprocessable Entity", errors)
        review_id = next(self._ids)
        self.reviews.append(
            {
                "id": review_id,
                "repo": f"{owner}/{repo}",
                "number": number,
                "event": event or "PENDING",
                "state": REVIEW_STATES.get(event or "", "PENDING"),
                "body": body,
                "commit_id": commit_id,
                "comments": comments,
                "user": self.bot_json(),
                "submitted_at": iso(utcnow()),
                "dismissed": None,
            }
        )
        for hook in self.after_review_hooks:
            hook(owner, repo, number)
        return review_id

    def review(self, owner: str, repo: str, number: int, review_id: int) -> dict[str, Any]:
        for record in self.reviews:
            if record["id"] == review_id and record["repo"] == f"{owner}/{repo}" and record["number"] == number:
                return record
        raise SimError(404, "Not Found")

    async def dismiss_review(self, owner: str, repo: str, number: int, review_id: int, message: str) -> None:
        record = self.review(owner, repo, number, review_id)
        if record["state"] not in ("APPROVED", "CHANGES_REQUESTED"):
            raise SimError(422, f"Can not dismiss a {record['state'].lower()} pull request review")
        record["state"] = "DISMISSED"
        record["dismissed"] = message

    async def create_issue_comment(self, owner: str, repo: str, number: int, body: str) -> int:
        return self.add_comment(owner, repo, number, body, self.bot_json())


def _validate_check_payload(payload: dict[str, Any], errors: list[str]) -> None:
    """GitHub's rules for check-run writes (raises 422 with every violation)."""
    status, conclusion = payload.get("status"), payload.get("conclusion")
    if status is not None and status not in CHECK_STATUSES:
        errors.append(f"status {status!r} is not valid")
    if conclusion is not None and conclusion not in CHECK_CONCLUSIONS:
        errors.append(f"conclusion {conclusion!r} is not valid")
    if status == "completed" and conclusion is None:
        errors.append("conclusion is required when status is completed")
    output = payload.get("output")
    if output is not None:
        if not isinstance(output, dict) or not output.get("title") or not output.get("summary"):
            errors.append("output requires a title and a summary")
        else:
            for key in ("summary", "text"):
                if len(str(output.get(key) or "")) > 65535:
                    errors.append(f"output.{key} is longer than 65535 characters")
            annotations = output.get("annotations") or []
            if len(annotations) > 50:
                errors.append("at most 50 annotations can be sent per request")
            for annotation in annotations:
                missing = [key for key in ANNOTATION_FIELDS if annotation.get(key) in (None, "")]
                if missing:
                    errors.append(f"annotation is missing {', '.join(missing)}")
                elif annotation["annotation_level"] not in ANNOTATION_LEVELS:
                    errors.append(f"annotation_level {annotation['annotation_level']!r} is not valid")
                elif not isinstance(annotation["start_line"], int) or not isinstance(annotation["end_line"], int):
                    errors.append("annotation start_line and end_line must be integers")
                elif annotation["start_line"] > annotation["end_line"]:
                    errors.append("annotation start_line is after end_line")
    actions = payload.get("actions")
    if actions is not None:
        if len(actions) > 3:
            errors.append("at most 3 actions are allowed")
        for action in actions:
            for key, limit in (("label", 20), ("description", 40), ("identifier", 20)):
                if not 0 < len(str(action.get(key) or "")) <= limit:
                    errors.append(f"action {key} must have 1-{limit} characters")
    if errors:
        raise SimError(422, "Validation Failed", [{"resource": "CheckRun", "message": e} for e in errors])


def _apply_check_patch(record: dict[str, Any], values: dict[str, Any], now: str) -> None:
    record["updated_ts"] = time.time()
    for key in ("name", "details_url", "external_id"):
        if key in values:
            record[key] = values[key]
    if values.get("conclusion") is not None:
        record.update(status="completed", conclusion=values["conclusion"], completed_at=now)
    elif values.get("status") is not None:
        # Validation guarantees a conclusion whenever the status is "completed".
        record.update(status=values["status"], conclusion=None, completed_at=None)
    if "output" in values:
        output = values["output"]
        record["output"] = {key: output.get(key) for key in ("title", "summary", "text")}
        # Like GitHub, annotations accumulate across updates (the app sends them in batches of 50).
        record["annotations"].extend(dict(a) for a in output.get("annotations") or [])
    if "actions" in values:
        record["actions"] = [dict(a) for a in values["actions"] or []]


def _comment_error(comment: dict[str, Any], hunks: dict[str, list[tuple[set[int], set[int]]]]) -> str | None:
    path, line, body = comment.get("path"), comment.get("line"), comment.get("body")
    if not path or not isinstance(line, int) or not body:
        return "review comments need path, line and body (the position field is not supported)"
    if path not in hunks:
        return f"pull_request_review_thread.path {path} is not part of the diff"
    side = 0 if comment.get("side", "RIGHT") == "RIGHT" else 1
    hunk = next((h for h in hunks[path] if line in h[side]), None)
    if hunk is None:
        return f"pull_request_review_thread.line {line} must be part of the diff"
    start = comment.get("start_line")
    if start is not None:
        start_side = 0 if comment.get("start_side", "RIGHT") == "RIGHT" else 1
        if not isinstance(start, int) or start >= line or start not in hunk[start_side]:
            return "pull_request_review_thread.start_line must precede line in the same hunk"
    return None
