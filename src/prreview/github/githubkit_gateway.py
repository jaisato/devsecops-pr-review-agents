"""githubkit-backed implementation of ``GitHubGateway`` (GitHub App installation auth)."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

from githubkit import AppInstallationAuthStrategy, GitHub
from githubkit.exception import RequestFailed

from prreview.config import Settings
from prreview.github.gateway import GitHubError

MAX_TARBALL_BYTES = 200 * 1024 * 1024
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_PR_FILES = 3000


class GitHubKitGateway:
    def __init__(self, client: GitHub[Any]) -> None:
        self.gh = client

    async def get_pull_request(self, owner: str, repo: str, number: int) -> dict[str, Any]:
        resp = await self.gh.arequest("GET", f"/repos/{owner}/{repo}/pulls/{number}")
        return resp.json()

    async def list_pull_request_files(self, owner: str, repo: str, number: int) -> list[dict[str, Any]]:
        files: list[dict[str, Any]] = []
        page = 1
        while len(files) < MAX_PR_FILES:
            resp = await self.gh.arequest(
                "GET",
                f"/repos/{owner}/{repo}/pulls/{number}/files",
                params={"per_page": 100, "page": page},
            )
            batch = resp.json()
            files.extend(batch)
            if len(batch) < 100:
                break
            page += 1
        return files

    async def get_file_text(self, owner: str, repo: str, path: str, ref: str) -> str | None:
        try:
            resp = await self.gh.arequest(
                "GET",
                f"/repos/{owner}/{repo}/contents/{quote(path, safe='/')}",
                params={"ref": ref},
                headers={"Accept": "application/vnd.github.raw+json"},
            )
        except RequestFailed as exc:
            if exc.response.status_code == 404:
                return None
            raise GitHubError(f"failed to fetch {path}@{ref}: {exc}") from exc
        content = resp.content
        if len(content) > MAX_FILE_BYTES or b"\x00" in content[:8000]:
            return None
        return content.decode("utf-8", errors="replace")

    async def get_tree_paths(self, owner: str, repo: str, sha: str) -> list[str]:
        resp = await self.gh.arequest("GET", f"/repos/{owner}/{repo}/git/trees/{sha}", params={"recursive": "1"})
        data = resp.json()
        return [item["path"] for item in data.get("tree", []) if item.get("type") == "blob"]

    async def download_tarball(self, owner: str, repo: str, ref: str) -> bytes:
        resp = await self.gh.arequest("GET", f"/repos/{owner}/{repo}/tarball/{ref}")
        content = resp.content
        if len(content) > MAX_TARBALL_BYTES:
            raise GitHubError(f"repository archive too large ({len(content)} bytes)")
        return content

    async def create_check_run(self, owner: str, repo: str, payload: dict[str, Any]) -> int:
        resp = await self.gh.arequest("POST", f"/repos/{owner}/{repo}/check-runs", json=payload)
        return int(resp.json()["id"])

    async def update_check_run(self, owner: str, repo: str, check_run_id: int, payload: dict[str, Any]) -> None:
        await self.gh.arequest("PATCH", f"/repos/{owner}/{repo}/check-runs/{check_run_id}", json=payload)

    async def create_review(self, owner: str, repo: str, number: int, payload: dict[str, Any]) -> int:
        resp = await self.gh.arequest("POST", f"/repos/{owner}/{repo}/pulls/{number}/reviews", json=payload)
        return int(resp.json()["id"])

    async def create_issue_comment(self, owner: str, repo: str, number: int, body: str) -> int:
        resp = await self.gh.arequest("POST", f"/repos/{owner}/{repo}/issues/{number}/comments", json={"body": body})
        return int(resp.json()["id"])

    async def dismiss_review(self, owner: str, repo: str, number: int, review_id: int, message: str) -> None:
        await self.gh.arequest(
            "PUT",
            f"/repos/{owner}/{repo}/pulls/{number}/reviews/{review_id}/dismissals",
            json={"message": message, "event": "DISMISS"},
        )

    async def get_permission(self, owner: str, repo: str, username: str) -> str:
        try:
            resp = await self.gh.arequest("GET", f"/repos/{owner}/{repo}/collaborators/{quote(username)}/permission")
        except RequestFailed as exc:
            if exc.response.status_code in (403, 404):
                return "none"
            raise
        data = resp.json()
        return str(data.get("role_name") or data.get("permission") or "none")


class GitHubAppClients:
    """Creates installation-scoped gateways; githubkit caches and refreshes the tokens."""

    def __init__(self, settings: Settings, **client_kwargs: Any) -> None:
        pem = settings.private_key_pem()
        if settings.github_app_id is None or pem is None:
            raise GitHubError("GitHub App id and private key must be configured")
        self.settings = settings
        self._app_id = settings.github_app_id
        self._pem = pem
        self._client_kwargs = client_kwargs
        self._cache: dict[int, GitHubKitGateway] = {}

    def for_installation(self, installation_id: int) -> GitHubKitGateway:
        gateway = self._cache.get(installation_id)
        if gateway is None:
            auth = AppInstallationAuthStrategy(self._app_id, self._pem, installation_id)
            client = GitHub(
                auth,
                base_url=self.settings.github_api_url,
                user_agent=f"{self.settings.github_app_slug}/0.1",
                **self._client_kwargs,
            )
            gateway = GitHubKitGateway(client)
            self._cache[installation_id] = gateway
        return gateway
