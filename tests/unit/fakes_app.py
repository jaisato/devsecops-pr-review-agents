"""Database-free stand-ins shared by the app-layer unit tests."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any


class FakeSession:
    def __init__(self, *, fail: bool = False, scalar_value: int = 2) -> None:
        self.fail = fail
        self.scalar_value = scalar_value
        self.executed: list[Any] = []

    async def scalar(self, *_: Any, **__: Any) -> int:
        return self.scalar_value

    async def execute(self, statement: Any, *_: Any, **__: Any) -> None:
        if self.fail:
            raise ConnectionError("database unavailable")
        self.executed.append(statement)


class FakeSessions:
    """Mimics ``async_sessionmaker``: ``sessions()`` and ``sessions.begin()`` are async context managers."""

    def __init__(self, session: FakeSession | None = None) -> None:
        self.session = session or FakeSession()

    def __call__(self) -> Any:
        return self._session()

    def begin(self) -> Any:
        return self._session()

    @asynccontextmanager
    async def _session(self) -> AsyncIterator[FakeSession]:
        yield self.session


class FakeEngine:
    def __init__(self) -> None:
        self.disposed = False

    async def dispose(self) -> None:
        self.disposed = True


class RecordingCheckpointer:
    def __init__(self) -> None:
        self.deleted: list[str] = []

    async def adelete_thread(self, thread_id: str) -> None:
        self.deleted.append(thread_id)
