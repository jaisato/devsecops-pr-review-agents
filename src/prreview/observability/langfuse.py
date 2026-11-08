"""Langfuse tracing (EU cloud) with secret masking and opt-in public trace links."""

from __future__ import annotations

import dataclasses
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from datetime import date, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, SecretBytes, SecretStr

from prreview.config import Settings
from prreview.domain.models import PullRequestRef
from prreview.guardrails.redact import redact_text
from prreview.logging import get_logger

log = get_logger(__name__)
_MAX_DEPTH = 40


def mask(*, data: Any, **_: Any) -> Any:
    """Redact secrets from everything sent to Langfuse.

    Langfuse hands over raw span payloads (LangGraph state with Pydantic models such as ``ChangedFile`` whose
    ``patch`` holds the unredacted diff, dataclasses, ``Send`` objects, LangChain messages) and serialises them
    after masking, so they are converted to plain JSON-like data first and every string is redacted.
    """
    return _redact(_plain(data, 0, set()))


def _redact(value: Any) -> Any:
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {(redact_text(k) if isinstance(k, str) else k): _redact(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact(v) for v in value]
    return value


def _plain(data: Any, depth: int, seen: set[int]) -> Any:
    """Convert any payload to dict/list/str/number/bool/None (the only shapes ``_redact`` must handle)."""
    if data is None or isinstance(data, str | bool | int | float):
        return data
    if isinstance(data, SecretStr | SecretBytes):
        return "<secret>"
    if isinstance(data, Enum):
        return _plain(data.value, depth, seen)
    if isinstance(data, bytes | bytearray | memoryview):
        return bytes(data).decode("utf-8", errors="replace")
    if isinstance(data, datetime | date):
        return data.isoformat()
    if isinstance(data, type):
        return f"<class {data.__qualname__}>"
    if depth >= _MAX_DEPTH or id(data) in seen:
        return f"<{type(data).__name__}>"
    seen = seen | {id(data)}
    nested = depth + 1
    if isinstance(data, BaseModel):
        return _plain(_dump(data), nested, seen)
    if dataclasses.is_dataclass(data):
        return {f.name: _plain(getattr(data, f.name, None), nested, seen) for f in dataclasses.fields(data)}
    if isinstance(data, Mapping):
        return {
            (k if isinstance(k, str) else str(_plain(k, nested, seen))): _plain(v, nested, seen)
            for k, v in data.items()
        }
    if isinstance(data, list | tuple | set | frozenset):
        return [_plain(v, nested, seen) for v in data]
    slots = getattr(type(data), "__slots__", None)
    if isinstance(slots, tuple) and slots:
        return {name: _plain(getattr(data, name, None), nested, seen) for name in slots}
    # Unknown objects become text, so nothing reaches Langfuse without passing through the redactor.
    return str(data)


def _dump(model: BaseModel) -> Any:
    with suppress(Exception):
        return model.model_dump(mode="json")
    with suppress(Exception):
        return model.model_dump()
    return str(model)


@dataclass
class TraceHandle:
    trace_id: str | None = None
    url: str | None = None
    callbacks: list[Any] = field(default_factory=list)
    # Makes the trace public; call it only after the repository's current visibility is known.
    publish: Callable[[PullRequestRef], None] = field(default=lambda pr: None)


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
        client = self.client
        allow_public = self.settings.langfuse_public_traces

        def publish(current: PullRequestRef) -> None:
            # The webhook's visibility may be stale (a repository made private while the job was queued),
            # so the trace stays private until the graph has fetched the repository's current metadata.
            if allow_public and not current.private:
                client.set_current_trace_as_public()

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
                tags=["pr-review", phase],
                metadata={"run_id": run_id, "repo": pr.full_name, "pr": str(pr.number), "head_sha": pr.head_sha},
            ),
        ):
            url = self.client.get_trace_url(trace_id=trace_id)
            yield TraceHandle(trace_id=trace_id, url=url, callbacks=[CallbackHandler()], publish=publish)
        try:
            self.client.flush()
        except Exception as exc:
            log.warning("langfuse_flush_failed", error=str(exc))
