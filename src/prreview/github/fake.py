"""In-memory GitHub used by tests, local demos and the offline evaluation harness.

It synthesises GitHub-compatible PR file patches (unified diff hunks) and tarballs from
plain ``{path: content}`` snapshots, and records every write for assertions.
"""

from __future__ import annotations

import difflib
import io
import itertools
import tarfile
import time
from dataclasses import dataclass, field
from typing import Any

from prreview.diff.lines import split_lines
from prreview.diff.parser import parse_patch
from prreview.github.gateway import GitHubError

# The event a review is submitted with -> the state GitHub then reports for it.
REVIEW_STATES = {"APPROVE": "APPROVED", "REQUEST_CHANGES": "CHANGES_REQUESTED", "COMMENT": "COMMENTED"}
REVIEW_EVENTS = frozenset(REVIEW_STATES)


class UnprocessableEntityError(GitHubError):
    """What GitHub answers (HTTP 422) to a review it cannot apply, e.g. a comment outside the diff."""

    status_code = 422


@dataclass
class FakePullRequest:
    number: int
    base_sha: str
    head_sha: str
    base_ref: str = "main"
    head_ref: str = "feature"
    title: str = "Change"
    body: str = ""
    author: str = "contributor"
    draft: bool = False


@dataclass
class FakeRepo:
    owner: str
    name: str
    repo_id: int
    private: bool = False
    snapshots: dict[str, dict[str, str]] = field(default_factory=dict)
    pulls: dict[int, FakePullRequest] = field(default_factory=dict)
    permissions: dict[str, str] = field(default_factory=dict)


class FakeGitHub:
    _ids = itertools.count(1000)

    def __init__(self) -> None:
        self.repos: dict[str, FakeRepo] = {}
        self.check_runs: dict[int, dict[str, Any]] = {}
        self.check_run_updates: list[tuple[int, dict[str, Any]]] = []
        self.reviews: list[dict[str, Any]] = []
        self.comments: list[dict[str, Any]] = []
        self.calls: list[tuple[str, tuple[Any, ...]]] = []
        self.after_review_hooks: list[Any] = []

    @property
    def bot_login(self) -> str:
        """Who signs the app's reviews: the App slug (``PRREVIEW_GITHUB_APP_SLUG``) followed by ``[bot]``."""
        return "devsecops-pr-review[bot]"

    # ------------------------------------------------------------------ setup helpers
    def add_repo(self, owner: str, name: str, *, repo_id: int | None = None, private: bool = False) -> FakeRepo:
        repo = FakeRepo(owner=owner, name=name, repo_id=repo_id or next(self._ids), private=private)
        self.repos[f"{owner}/{name}"] = repo
        return repo

    def add_pull_request(
        self,
        owner: str,
        name: str,
        *,
        base_files: dict[str, str],
        head_files: dict[str, str],
        number: int = 1,
        title: str = "Change",
        body: str = "",
        author: str = "contributor",
        base_sha: str | None = None,
        head_sha: str | None = None,
    ) -> FakePullRequest:
        repo = self.repos.get(f"{owner}/{name}") or self.add_repo(owner, name)
        base_sha = base_sha or f"{next(self._ids):040x}"
        head_sha = head_sha or f"{next(self._ids):040x}"
        repo.snapshots[base_sha] = dict(base_files)
        repo.snapshots[head_sha] = dict(head_files)
        pr = FakePullRequest(number=number, base_sha=base_sha, head_sha=head_sha, title=title, body=body, author=author)
        repo.pulls[number] = pr
        return pr

    def add_review(
        self, owner: str, name: str, number: int, *, login: str, state: str = "CHANGES_REQUESTED", kind: str = "User"
    ) -> int:
        """A review by someone else: a human reviewer or another app."""
        pr = self._repo(owner, name).pulls[number]
        review_id = next(self._ids)
        self.reviews.append(
            {
                "id": review_id,
                "repo": f"{owner}/{name}",
                "number": number,
                "user": {"login": login, "type": kind},
                "state": state,
                "commit_id": pr.head_sha,
                "body": "",
            }
        )
        return review_id

    def push(self, owner: str, name: str, number: int, head_files: dict[str, str]) -> str:
        repo = self._repo(owner, name)
        sha = f"{next(self._ids):040x}"
        repo.snapshots[sha] = dict(head_files)
        repo.pulls[number].head_sha = sha
        return sha

    def webhook_payload(
        self, owner: str, name: str, number: int, *, action: str = "opened", installation_id: int = 1
    ) -> dict[str, Any]:
        repo = self._repo(owner, name)
        pr = repo.pulls[number]
        return {
            "action": action,
            "number": number,
            "installation": {"id": installation_id},
            "repository": self._repo_json(repo),
            "pull_request": self._pr_json(repo, pr),
            "sender": {"login": pr.author, "type": "User"},
        }

    # ------------------------------------------------------------------ gateway API
    def _repo(self, owner: str, name: str) -> FakeRepo:
        try:
            return self.repos[f"{owner}/{name}"]
        except KeyError as exc:
            raise GitHubError(f"unknown repo {owner}/{name}") from exc

    def _repo_json(self, repo: FakeRepo) -> dict[str, Any]:
        return {
            "id": repo.repo_id,
            "name": repo.name,
            "full_name": f"{repo.owner}/{repo.name}",
            "private": repo.private,
            "owner": {"login": repo.owner},
        }

    def _pr_json(self, repo: FakeRepo, pr: FakePullRequest) -> dict[str, Any]:
        return {
            "number": pr.number,
            "title": pr.title,
            "body": pr.body,
            "draft": pr.draft,
            "state": "open",
            "html_url": f"https://github.com/{repo.owner}/{repo.name}/pull/{pr.number}",
            "user": {"login": pr.author},
            "head": {"sha": pr.head_sha, "ref": pr.head_ref, "repo": self._repo_json(repo)},
            "base": {"sha": pr.base_sha, "ref": pr.base_ref, "repo": self._repo_json(repo)},
        }

    async def get_pull_request(self, owner: str, repo: str, number: int) -> dict[str, Any]:
        self.calls.append(("get_pull_request", (owner, repo, number)))
        r = self._repo(owner, repo)
        return self._pr_json(r, r.pulls[number])

    async def list_pull_request_files(self, owner: str, repo: str, number: int) -> list[dict[str, Any]]:
        r = self._repo(owner, repo)
        pr = r.pulls[number]
        base, head = r.snapshots[pr.base_sha], r.snapshots[pr.head_sha]
        out: list[dict[str, Any]] = []
        for path in sorted(set(base) | set(head)):
            before, after = base.get(path), head.get(path)
            if before == after:
                continue
            status = "added" if before is None else "removed" if after is None else "modified"
            patch, adds, dels = _patch(before or "", after or "")
            out.append(
                {
                    "filename": path,
                    "status": status,
                    "additions": adds,
                    "deletions": dels,
                    "changes": adds + dels,
                    "patch": patch,
                }
            )
        return out

    async def get_file_text(self, owner: str, repo: str, path: str, ref: str) -> str | None:
        return self._repo(owner, repo).snapshots.get(ref, {}).get(path)

    async def get_tree_paths(self, owner: str, repo: str, sha: str) -> list[str]:
        return sorted(self._repo(owner, repo).snapshots.get(sha, {}))

    async def download_tarball(self, owner: str, repo: str, ref: str) -> bytes:
        files = self._repo(owner, repo).snapshots[ref]
        return make_tarball(files, prefix=f"{owner}-{repo}-{ref[:7]}")

    async def create_check_run(self, owner: str, repo: str, payload: dict[str, Any]) -> int:
        check_id = next(self._ids)
        self.check_runs[check_id] = {"repo": f"{owner}/{repo}", **payload}
        return check_id

    async def update_check_run(self, owner: str, repo: str, check_run_id: int, payload: dict[str, Any]) -> None:
        self.check_run_updates.append((check_run_id, payload))
        self.check_runs[check_run_id].update(payload)

    async def create_review(self, owner: str, repo: str, number: int, payload: dict[str, Any]) -> int:
        await self._validate_review(owner, repo, number, payload)
        review_id = next(self._ids)
        self.reviews.append(
            {
                "id": review_id,
                "repo": f"{owner}/{repo}",
                "number": number,
                "user": {"login": self.bot_login, "type": "Bot"},
                "state": REVIEW_STATES.get(payload.get("event") or "", "PENDING"),
                **payload,
            }
        )
        for hook in self.after_review_hooks:
            hook(owner, repo, number)
        return review_id

    async def _validate_review(self, owner: str, repo: str, number: int, payload: dict[str, Any]) -> None:
        """Reject what the GitHub API rejects with 422: unknown events/commits and comments that are not
        anchored to lines of the pull request diff (multi-line comments must stay within one hunk)."""
        event = payload.get("event")
        if event is not None and event not in REVIEW_EVENTS:
            raise UnprocessableEntityError(f"422: invalid review event {event!r}")
        commit_id = payload.get("commit_id")
        if commit_id and commit_id not in self._repo(owner, repo).snapshots:
            raise UnprocessableEntityError(f"422: commit_id {commit_id!r} is not part of the pull request")
        patches = {
            f["filename"]: parse_patch(f.get("patch")) for f in await self.list_pull_request_files(owner, repo, number)
        }
        for comment in payload.get("comments", []):
            lines = patches.get(comment.get("path", ""))
            if lines is None:
                raise UnprocessableEntityError(f"422: path {comment.get('path')!r} is not part of the diff")
            line = comment.get("line")
            if not isinstance(line, int) or lines.hunk_of(line) is None:
                raise UnprocessableEntityError(f"422: line {line!r} of {comment['path']} is not part of the diff")
            start = comment.get("start_line")
            if start is not None and (not isinstance(start, int) or start > line or not lines.same_hunk(start, line)):
                raise UnprocessableEntityError("422: start_line must be part of the same hunk as the line")

    async def list_reviews(self, owner: str, repo: str, number: int) -> list[dict[str, Any]]:
        self._repo(owner, repo)
        return [
            {key: review.get(key) for key in ("id", "user", "state", "commit_id", "body")}
            for review in self.reviews
            if review["repo"] == f"{owner}/{repo}" and review["number"] == number
        ]

    async def create_issue_comment(self, owner: str, repo: str, number: int, body: str) -> int:
        comment_id = next(self._ids)
        self.comments.append({"id": comment_id, "repo": f"{owner}/{repo}", "number": number, "body": body})
        return comment_id

    async def dismiss_review(self, owner: str, repo: str, number: int, review_id: int, message: str) -> None:
        for review in self.reviews:
            if review["id"] == review_id:
                review["state"] = "DISMISSED"
                review["dismissed"] = message

    async def get_permission(self, owner: str, repo: str, username: str) -> str:
        return self._repo(owner, repo).permissions.get(username, "none")


class FakeGitHubFactory:
    def __init__(self, github: FakeGitHub) -> None:
        self.github = github

    def for_installation(self, installation_id: int) -> FakeGitHub:
        return self.github


def _patch(before: str, after: str) -> tuple[str, int, int]:
    # Lines end at "\n" only, as in git: GitHub numbers the diff of form feeds or U+2028 the same way.
    diff = list(difflib.unified_diff(split_lines(before), split_lines(after), lineterm="", n=3))[2:]
    adds = sum(1 for line in diff if line.startswith("+"))
    dels = sum(1 for line in diff if line.startswith("-"))
    return "\n".join(diff), adds, dels


def make_tarball(files: dict[str, str], prefix: str = "repo") -> bytes:
    """GitHub-style tarball: a single top-level directory containing the snapshot."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for path, content in sorted(files.items()):
            data = content.encode()
            info = tarfile.TarInfo(name=f"{prefix}/{path}")
            info.size = len(data)
            info.mtime = int(time.time())
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()
