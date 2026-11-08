"""Postgres-backed regression tests: dismissals keep the finding's details."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

import pytest

from prreview.github.fake import FakeGitHub, FakeGitHubFactory
from prreview.llm.client import LLMClient
from prreview.queue.inline import InlineControl, InlineEnqueuer
from prreview.queue.resources import Resources, close_resources, create_resources
from tests.scenarios import sqli_github, sqli_llm, sqli_sandbox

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
