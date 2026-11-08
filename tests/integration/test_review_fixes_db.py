"""Postgres-backed regression tests: dismissals keep the finding's details, the kill switch is read live."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

import pytest

from prreview.github.fake import FakeGitHub, FakeGitHubFactory
from prreview.llm.client import LLMClient, ScriptedLLM
from prreview.persistence import repository as repo
from prreview.persistence.recorder import DbRecorder
from prreview.queue.inline import InlineControl, InlineEnqueuer
from prreview.queue.resources import Resources, close_resources, create_resources
from tests.scenarios import quiet_llm, sqli_github, sqli_llm, sqli_sandbox

pytestmark = pytest.mark.integration

Stack = tuple[Resources, InlineEnqueuer, InlineControl]


@pytest.fixture
async def stack(migrated_settings) -> AsyncIterator[Callable[[FakeGitHub, Callable[[], LLMClient]], Awaitable[Stack]]]:
    created: list[Resources] = []

    async def make(gh: FakeGitHub, llm_factory: Callable[[], LLMClient]) -> Stack:
        res = await create_resources(
            migrated_settings,
            github=FakeGitHubFactory(gh),
            llm_factory=llm_factory,
            sandbox_factory=sqli_sandbox,
            extra={"osv": None},
        )
        created.append(res)
        enqueuer = InlineEnqueuer(res)
        return res, enqueuer, InlineControl(res, enqueuer)

    try:
        yield make
    finally:
        for res in created:
            async with res.sessions.begin() as session:
                await repo.put_setting(session, "kill_switch", {"enabled": False})
            await close_resources(res)


async def _review(enqueuer: InlineEnqueuer, installation_id: int, repo_id: int, name: str) -> dict[str, Any]:
    queued = await enqueuer.review(
        installation_id=installation_id, repo_id=repo_id, owner="acme", repo_name=name, number=7, head_sha="h"
    )
    assert queued
    result = enqueuer.results[-1]
    assert result is not None
    return result


async def test_dismiss_records_what_was_dismissed(stack):
    gh = sqli_github(name="vault", repo_id=4301)
    res, enqueuer, control = await stack(gh, sqli_llm)
    result = await _review(enqueuer, 31, 4301, "vault")
    finding = result["final_findings"][0]

    async def dismiss(fingerprint: str) -> Any:
        await control.command(
            installation_id=31,
            repo_id=4301,
            owner="acme",
            repo_name="vault",
            number=7,
            author="maintainer",
            body=f"/ai-review dismiss {fingerprint}",
        )
        assert control.outcomes[-1] == "dismissed"
        item = await res.store.aget(("suppressions", "4301"), fingerprint)
        assert item is not None
        return item.value

    stored = await dismiss(finding.fingerprint)
    assert stored["title"] == finding.title and stored["path"] == "app/db.py" and stored["cwe"] == ["CWE-89"]
    assert stored["by"] == "maintainer" and stored["pr"] == 7
    unknown = await dismiss("abcdef0123456789abcd")
    assert "title" not in unknown


async def test_db_recorder_reads_the_kill_switch_at_call_time(stack):
    res, _, _ = await stack(sqli_github(name="switch", repo_id=4302), sqli_llm)
    recorder = DbRecorder(res.sessions)
    assert not await recorder.kill_switch_enabled()
    async with res.sessions.begin() as session:
        await repo.put_setting(session, "kill_switch", {"enabled": True})
    assert await recorder.kill_switch_enabled()


async def test_kill_switch_stops_a_review_that_is_already_running(stack):
    holder: list[Resources] = []

    class OperatorStopsDuringTriage(ScriptedLLM):
        async def structured(self, **kwargs: Any) -> Any:
            if kwargs["task"] == "diff_triage":
                async with holder[0].sessions.begin() as session:
                    await repo.put_setting(session, "kill_switch", {"enabled": True})
            return await super().structured(**kwargs)

    gh = sqli_github(name="inflight", repo_id=4303)
    res, enqueuer, _ = await stack(gh, lambda: OperatorStopsDuringTriage(quiet_llm().responses))
    holder.append(res)
    result = await _review(enqueuer, 33, 4303, "inflight")

    assert result["status"] == "skipped" and gh.reviews == []
    assert gh.check_runs[result["check_run_id"]]["conclusion"] == "cancelled"
    async with res.sessions() as session:
        run = await repo.get_run(session, result["run_id"])
        assert run is not None and run.status == "skipped"
