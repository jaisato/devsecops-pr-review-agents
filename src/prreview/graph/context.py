"""Runtime dependencies injected into every node through ``Runtime[ReviewContext]``.

The context is not checkpointed: a resumed run (after a human approval) receives a fresh
context, so no client, credential or connection ever lands in the checkpoint store.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from prreview.config import Settings
from prreview.domain.models import Finding, PullRequestRef
from prreview.github.gateway import GitHubGateway
from prreview.llm.client import LLMClient
from prreview.sandbox.client import SandboxClient
from prreview.tools.osv import OSVClient


class ReviewRecorder(Protocol):
    """Persistence + audit hooks (Postgres in production, in-memory in tests)."""

    async def run_started(self, run_id: str, pr: PullRequestRef, thread_id: str) -> None: ...

    async def run_updated(self, run_id: str, **fields: Any) -> None: ...

    async def findings(self, run_id: str, findings: list[Finding]) -> None: ...

    async def audit(
        self, event: str, payload: dict[str, Any], *, run_id: str | None = None, actor: str = "system"
    ) -> None: ...

    async def is_paused(self, repo_id: int) -> bool: ...

    async def kill_switch_enabled(self) -> bool:
        """The operator's global kill switch, read at call time (it can change while a review runs)."""
        ...


@dataclass
class MemoryRecorder:
    runs: dict[str, dict[str, Any]] = field(default_factory=dict)
    stored_findings: dict[str, list[Finding]] = field(default_factory=dict)
    events: list[tuple[str, dict[str, Any], str | None, str]] = field(default_factory=list)
    paused_repos: set[int] = field(default_factory=set)
    kill_switch: bool = False

    async def run_started(self, run_id: str, pr: PullRequestRef, thread_id: str) -> None:
        self.runs[run_id] = {"pr": pr, "thread_id": thread_id, "status": "running"}

    async def run_updated(self, run_id: str, **fields: Any) -> None:
        self.runs.setdefault(run_id, {}).update(fields)

    async def findings(self, run_id: str, findings: list[Finding]) -> None:
        self.stored_findings[run_id] = list(findings)

    async def audit(
        self, event: str, payload: dict[str, Any], *, run_id: str | None = None, actor: str = "system"
    ) -> None:
        self.events.append((event, payload, run_id, actor))

    async def is_paused(self, repo_id: int) -> bool:
        return repo_id in self.paused_repos

    async def kill_switch_enabled(self) -> bool:
        return self.kill_switch


@dataclass
class ReviewContext:
    settings: Settings
    github: GitHubGateway
    llm: LLMClient
    recorder: ReviewRecorder
    sandbox: SandboxClient | None = None
    osv: OSVClient | None = None
    monthly_budget_exceeded: bool = False
    langfuse_trace_url: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)
