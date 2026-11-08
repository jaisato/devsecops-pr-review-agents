"""Langfuse tracing (EU cloud) with secret masking and opt-in public trace links."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from prreview.config import Settings
from prreview.domain.models import PullRequestRef
from prreview.guardrails.redact import redact_text
from prreview.logging import get_logger

log = get_logger(__name__)


def mask(*, data: Any, **_: Any) -> Any:
    """Recursively redact secrets from everything sent to Langfuse."""
    if isinstance(data, str):
        return redact_text(data)
    if isinstance(data, dict):
        return {k: mask(data=v) for k, v in data.items()}
    if isinstance(data, list | tuple):
        return [mask(data=v) for v in data]
    return data


@dataclass
class TraceHandle:
    trace_id: str | None = None
    url: str | None = None
    callbacks: list[Any] = field(default_factory=list)


class Tracing:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.client: Any = None
        if settings.langfuse_enabled:
            from langfuse import Langfuse

            self.client = Langfuse(
                public_key=settings.langfuse_public_key,
                secret_key=settings.langfuse_secret_key.get_secret_value() if settings.langfuse_secret_key else None,
                base_url=settings.langfuse_base_url,
                environment=settings.environment,
                release=settings.release,
                mask=mask,
            )

    @contextmanager
    def review(self, run_id: str, pr: PullRequestRef, *, phase: str = "review") -> Iterator[TraceHandle]:
        if self.client is None:
            yield TraceHandle()
            return
        from langfuse import propagate_attributes
        from langfuse.langchain import CallbackHandler

        trace_id = self.client.create_trace_id(seed=run_id)
        public = self.settings.langfuse_public_traces and not pr.private
        with (
            self.client.start_as_current_observation(
                name=f"pr-{phase}",
                as_type="agent",
                trace_context={"trace_id": trace_id},
                input={"repo": pr.full_name, "pr": pr.number, "head_sha": pr.head_sha},
            ),
            propagate_attributes(
                session_id=f"{pr.full_name}#{pr.number}",
                trace_name="devsecops-pr-review",
                tags=["pr-review", phase, "public" if public else "private"],
                metadata={"run_id": run_id, "repo": pr.full_name, "pr": str(pr.number), "head_sha": pr.head_sha},
            ),
        ):
            if public:
                self.client.set_current_trace_as_public()
            url = self.client.get_trace_url(trace_id=trace_id)
            yield TraceHandle(trace_id=trace_id, url=url, callbacks=[CallbackHandler()])
        try:
            self.client.flush()
        except Exception as exc:
            log.warning("langfuse_flush_failed", error=str(exc))
