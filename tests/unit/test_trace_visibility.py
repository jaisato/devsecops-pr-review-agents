"""Langfuse traces become public only after the graph has fetched the repository's current visibility."""

from __future__ import annotations

import contextlib
from typing import Any

import langfuse
import langfuse.langchain
import pytest

from prreview.config import Settings
from prreview.domain.models import PullRequestRef
from prreview.graph.context import MemoryRecorder, ReviewContext
from prreview.graph.runner import run_review
from prreview.observability.langfuse import Tracing


class FakeLangfuse:
    def __init__(self) -> None:
        self.public_calls = 0

    def create_trace_id(self, seed: str) -> str:
        return f"trace-{seed}"

    @contextlib.contextmanager
    def start_as_current_observation(self, **_: Any):
        yield None

    def set_current_trace_as_public(self) -> None:
        self.public_calls += 1

    def get_trace_url(self, trace_id: str) -> str:
        return f"https://langfuse.example/{trace_id}"

    def flush(self) -> None:
        return None


class StubGraph:
    def __init__(self, result: dict[str, Any]) -> None:
        self.result = result

    async def ainvoke(self, *_: Any, **__: Any) -> dict[str, Any]:
        return self.result


def _pr(*, private: bool) -> PullRequestRef:
    return PullRequestRef(
        installation_id=1,
        repo_id=2,
        owner="acme",
        repo="shop",
        number=7,
        head_sha="a" * 40,
        base_sha="b" * 40,
        base_ref="main",
        private=private,
    )


@pytest.fixture
def tracing(monkeypatch) -> tuple[Tracing, FakeLangfuse]:
    monkeypatch.setattr(langfuse, "propagate_attributes", lambda **_: contextlib.nullcontext())
    monkeypatch.setattr(langfuse.langchain, "CallbackHandler", object)
    t = Tracing(Settings(_env_file=None, environment="test", langfuse_public_traces=True))  # type: ignore[call-arg]
    fake = FakeLangfuse()
    t.client = fake
    return t, fake


def test_entering_a_trace_never_makes_it_public(tracing):
    t, fake = tracing
    with t.review("run-1", _pr(private=False)) as handle:
        assert fake.public_calls == 0
        handle.publish(_pr(private=True))
        assert fake.public_calls == 0
        handle.publish(_pr(private=False))
    assert fake.public_calls == 1


def test_public_traces_can_be_disabled(tracing):
    t, fake = tracing
    t.settings = t.settings.model_copy(update={"langfuse_public_traces": False})
    with t.review("run-1", _pr(private=False)) as handle:
        handle.publish(_pr(private=False))
    assert fake.public_calls == 0


@pytest.mark.parametrize(("fresh_private", "expected"), [(True, 0), (False, 1)])
async def test_run_review_publishes_by_the_freshly_fetched_visibility(tracing, fresh_private, expected):
    t, fake = tracing
    ctx = ReviewContext(
        settings=t.settings,
        github=None,
        llm=None,
        recorder=MemoryRecorder(),
        sandbox=None,
        osv=None,  # type: ignore[arg-type]
    )
    # The webhook said public; the repository was made private while the job waited in the queue.
    graph = StubGraph({"pr": _pr(private=fresh_private), "status": "published"})
    await run_review(graph, ctx, t, run_id="run-1", pr=_pr(private=False))
    assert fake.public_calls == expected


async def test_run_review_keeps_the_trace_private_without_fresh_metadata(tracing):
    t, fake = tracing
    ctx = ReviewContext(
        settings=t.settings,
        github=None,
        llm=None,
        recorder=MemoryRecorder(),
        sandbox=None,
        osv=None,  # type: ignore[arg-type]
    )
    await run_review(StubGraph({"status": "skipped"}), ctx, t, run_id="run-1", pr=_pr(private=False))
    assert fake.public_calls == 0
