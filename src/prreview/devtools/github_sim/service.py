"""What a simulated contributor and maintainer can do; every action sends the matching webhook."""

from __future__ import annotations

import uuid
from typing import Any

from prreview.devtools.github_sim.cases import CaseCatalog
from prreview.devtools.github_sim.hooks import (
    WebhookSender,
    check_run_event,
    issue_comment_event,
    pull_request_event,
)
from prreview.devtools.github_sim.store import Delivery, SimError, SimGitHub
from prreview.github.fake import FakePullRequest


class SimService:
    def __init__(self, sim: SimGitHub, catalog: CaseCatalog, sender: WebhookSender) -> None:
        self.sim = sim
        self.catalog = catalog
        self.sender = sender

    async def _deliver(self, event: str, payload: dict[str, Any], *, repo: str, number: int | None) -> Delivery:
        delivery = Delivery(
            guid=str(uuid.uuid4()), event=event, action=payload.get("action"), payload=payload, repo=repo, number=number
        )
        self.sim.record_delivery(delivery)
        return await self.sender.send(delivery)

    async def open_case(self, case_id: str) -> tuple[FakePullRequest, Delivery]:
        case = self.catalog.get(case_id)
        if case is None:
            raise SimError(404, f"Unknown case {case_id!r}")
        return await self.open_pull_request(
            repo_name=case.id,
            title=case.title,
            body=case.body,
            base_files=case.base_files,
            head_files=case.head_files,
            case_id=case.id,
        )

    async def open_pull_request(
        self,
        *,
        repo_name: str,
        title: str,
        body: str,
        base_files: dict[str, str],
        head_files: dict[str, str],
        case_id: str | None = None,
    ) -> tuple[FakePullRequest, Delivery]:
        pr = self.sim.open_pull_request(
            repo_name=repo_name, title=title, body=body, base_files=base_files, head_files=head_files, case_id=case_id
        )
        owner = self.sim.settings.owner
        payload = pull_request_event(self.sim, owner, repo_name, pr.number, "opened")
        return pr, await self._deliver("pull_request", payload, repo=f"{owner}/{repo_name}", number=pr.number)

    async def push(self, owner: str, name: str, number: int, files: dict[str, str | None] | None = None) -> Delivery:
        before, _ = self.sim.push_commit(owner, name, number, files)
        payload = pull_request_event(self.sim, owner, name, number, "synchronize", before=before)
        return await self._deliver("pull_request", payload, repo=f"{owner}/{name}", number=number)

    async def comment(self, owner: str, name: str, number: int, body: str) -> Delivery:
        """A comment by the maintainer (``/ai-review ...`` commands are parsed by the app)."""
        comment_id = self.sim.add_comment(owner, name, number, body, self.sim.user_json(self.sim.settings.maintainer))
        self.sim.touch(f"{owner}/{name}", number)
        payload = issue_comment_event(self.sim, owner, name, number, self.sim.comment(comment_id))
        return await self._deliver("issue_comment", payload, repo=f"{owner}/{name}", number=number)

    async def press(self, check_run_id: int, identifier: str) -> Delivery:
        """The maintainer clicks one of the check run's requested-action buttons."""
        record = self.sim.check_run(check_run_id)
        if identifier not in {action["identifier"] for action in record["actions"]}:
            raise SimError(422, f"Check run {check_run_id} has no action {identifier!r}")
        return await self._check_run_event(record, "requested_action", identifier)

    async def rerequest(self, check_run_id: int) -> Delivery:
        """The maintainer clicks "Re-run" on a check run."""
        return await self._check_run_event(self.sim.check_run(check_run_id), "rerequested", None)

    async def _check_run_event(self, record: dict[str, Any], action: str, identifier: str | None) -> Delivery:
        pulls = self.sim.pulls_for_sha(record["repo"], record["head_sha"])
        for number in pulls:
            self.sim.touch(record["repo"], number)
        payload = check_run_event(self.sim, record, action, sender=self.sim.settings.maintainer, identifier=identifier)
        return await self._deliver("check_run", payload, repo=record["repo"], number=pulls[-1] if pulls else None)

    async def redeliver(self, guid: str) -> Delivery:
        return await self.sender.send(self.sim.delivery(guid))
