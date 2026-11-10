"""githubkit-backed implementation of ``GitHubGateway`` (GitHub App installation auth)."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote, urljoin

import httpx
from githubkit import AppInstallationAuthStrategy, GitHub
from githubkit.exception import RequestFailed

from prreview.config import Settings
from prreview.github.gateway import GitHubError

MAX_TARBALL_BYTES = 200 * 1024 * 1024
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_PR_FILES = 3000
MAX_PR_REVIEWS = 1000
ARCHIVE_TIMEOUT = httpx.Timeout(60.0, connect=10.0)
_REDIRECTS = frozenset({301, 302, 303, 307, 308})


async def _read_capped(resp: Any, what: str) -> bytes:
    """Read a streamed archive response (httpx or githubkit's httpx2) and abort past ``MAX_TARBALL_BYTES``."""
    if resp.status_code >= 400:
        raise GitHubError(f"failed to download the archive of {what}: HTTP {resp.status_code}")
    declared = resp.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > MAX_TARBALL_BYTES:
        raise GitHubError(f"repository archive of {what} too large ({declared} bytes)")
    content = bytearray()
    async for chunk in resp.aiter_bytes():
        content.extend(chunk)
        if len(content) > MAX_TARBALL_BYTES:
            raise GitHubError(f"repository archive of {what} too large (more than {MAX_TARBALL_BYTES} bytes)")
    return bytes(content)


class GitHubKitGateway:
    def __init__(self, client: GitHub[Any], *, archive_transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.gh = client
        self._archive_transport = archive_transport

    async def get_pull_request(self, owner: str, repo: str, number: int) -> dict[str, Any]:
        resp = await self.gh.arequest("GET", f"/repos/{owner}/{repo}/pulls/{number}")
        return resp.json()

    async def _pages(self, path: str, limit: int) -> list[dict[str, Any]]:
        """A paginated list, read page by page until it ends or holds ``limit`` items."""
        items: list[dict[str, Any]] = []
        page = 1
        while len(items) < limit:
            resp = await self.gh.arequest("GET", path, params={"per_page": 100, "page": page})
            batch = resp.json()
            items.extend(batch)
            if len(batch) < 100:
                break
            page += 1
        return items

    async def list_pull_request_files(self, owner: str, repo: str, number: int) -> list[dict[str, Any]]:
        return await self._pages(f"/repos/{owner}/{repo}/pulls/{number}/files", MAX_PR_FILES)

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
        """Stream the archive with a hard cap: the head ref, hence the archive size, is attacker-controlled.

        The API answers with a redirect to a short-lived pre-signed URL that is fetched with a plain client: no
        credentials go to another host and the archive bypasses githubkit's in-memory HTTP cache.
        """
        what = f"{owner}/{repo}@{ref}"
        path = f"/repos/{owner}/{repo}/tarball/{quote(ref, safe='/')}"
        try:
            async with self.gh.get_async_client() as client, client.stream("GET", path, follow_redirects=False) as resp:
                location = resp.headers.get("location") if resp.status_code in _REDIRECTS else None
                if location is None:
                    return await _read_capped(resp, what)
                location = urljoin(str(resp.url), location)
            async with (
                httpx.AsyncClient(
                    transport=self._archive_transport, timeout=ARCHIVE_TIMEOUT, follow_redirects=True
                ) as plain,
                plain.stream("GET", location) as archive,
            ):
                return await _read_capped(archive, what)
        except GitHubError:
            raise
        except Exception as exc:
            raise GitHubError(f"failed to download the archive of {what}: {exc}") from exc

    async def create_check_run(self, owner: str, repo: str, payload: dict[str, Any]) -> int:
        resp = await self.gh.arequest("POST", f"/repos/{owner}/{repo}/check-runs", json=payload)
        return int(resp.json()["id"])

    async def update_check_run(self, owner: str, repo: str, check_run_id: int, payload: dict[str, Any]) -> None:
        await self.gh.arequest("PATCH", f"/repos/{owner}/{repo}/check-runs/{check_run_id}", json=payload)

    async def create_review(self, owner: str, repo: str, number: int, payload: dict[str, Any]) -> int:
        resp = await self.gh.arequest("POST", f"/repos/{owner}/{repo}/pulls/{number}/reviews", json=payload)
        return int(resp.json()["id"])

    async def list_reviews(self, owner: str, repo: str, number: int) -> list[dict[str, Any]]:
        # Oldest first: past the limit the newest reviews go unseen, which can keep a block but never lift one.
        return await self._pages(f"/repos/{owner}/{repo}/pulls/{number}/reviews", MAX_PR_REVIEWS)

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
        # permission is the base access (maintain reads as write, triage as read); role_name can be a custom role's name.
        return str(resp.json().get("permission") or "none")


class GitHubAppClients:
    """Creates installation-scoped gateways; githubkit caches and refreshes the tokens."""

    def __init__(
        self, settings: Settings, *, archive_transport: httpx.AsyncBaseTransport | None = None, **client_kwargs: Any
    ) -> None:
        pem = settings.private_key_pem()
        if settings.github_app_id is None or pem is None:
            raise GitHubError("GitHub App id and private key must be configured")
        self.settings = settings
        self._app_id = settings.github_app_id
        self._pem = pem
        self._client_kwargs = client_kwargs
        self._archive_transport = archive_transport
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
            gateway = GitHubKitGateway(client, archive_transport=self._archive_transport)
            self._cache[installation_id] = gateway
        return gateway
