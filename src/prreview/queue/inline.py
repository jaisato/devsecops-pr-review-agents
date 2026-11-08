"""In-process job execution for tests and single-process local demos (no worker needed)."""

from __future__ import annotations

import asyncio
from typing import Any

from prreview.queue import handlers
from prreview.queue.admission import admit_review
from prreview.queue.resources import Resources


class InlineEnqueuer:
    def __init__(self, res: Resources, *, background: bool = False) -> None:
        self.res = res
        self.background = background
        self.tasks: set[asyncio.Task[Any]] = set()
        self.results: list[dict[str, Any] | None] = []

    async def _dispatch(self, coro: Any) -> None:
        if self.background:
            task = asyncio.create_task(coro)
            self.tasks.add(task)
            task.add_done_callback(self.tasks.discard)
        else:
            self.results.append(await coro)

    async def review(
        self,
        *,
        installation_id: int,
        repo_id: int,
        owner: str,
        repo_name: str,
        number: int,
        head_sha: str,
        trigger: str = "pull_request",
        private: bool = True,
        account_login: str = "",
    ) -> bool:
        async with self.res.sessions.begin() as session:
            admission = await admit_review(
                session,
                self.res.settings,
                installation_id=installation_id,
                account_login=account_login or owner,
                repo_id=repo_id,
                repo_full_name=f"{owner}/{repo_name}",
                number=number,
                head_sha=head_sha,
                private=private,
                trigger=trigger,
            )
        if not admission.admitted or admission.run_id is None:
            return False
        await self._dispatch(
            handlers.handle_review(
                self.res,
                run_id=admission.run_id,
                installation_id=installation_id,
                repo_id=repo_id,
                owner=owner,
                repo_name=repo_name,
                number=number,
                head_sha=head_sha,
                private=private,
            )
        )
        return True

    async def resume(self, **kwargs: Any) -> None:
        await self._dispatch(handlers.handle_resume(self.res, **kwargs))


class InlineControl:
    def __init__(self, res: Resources, enqueuer: InlineEnqueuer) -> None:
        self.res = res
        self.enqueuer = enqueuer
        self.outcomes: list[str] = []

    async def check_action(self, **kwargs: Any) -> None:
        self.outcomes.append(await handlers.handle_check_action(self.res, self.enqueuer, **kwargs))

    async def command(self, **kwargs: Any) -> None:
        self.outcomes.append(await handlers.handle_command(self.res, self.enqueuer, **kwargs))
