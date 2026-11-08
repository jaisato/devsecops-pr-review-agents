"""Sandbox runner HTTP service (runs on the isolated runner VM, private network only)."""

from __future__ import annotations

import asyncio
import time
from collections import OrderedDict
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, File, Header, HTTPException, UploadFile
from fastapi.concurrency import run_in_threadpool
from pydantic import ValidationError

from prreview.logging import configure_logging, get_logger
from prreview.sandbox.protocol import MAX_SKEW_S, JobRequest, JobResponse, verify_request
from prreview.sandbox.runner.config import RunnerSettings

log = get_logger(__name__)
BUSY_RETRY_AFTER_S = 10


class ReplayCache:
    """Remembers recently seen job ids for the signature validity window."""

    def __init__(self, ttl_s: int = MAX_SKEW_S * 2, max_items: int = 10_000) -> None:
        self.ttl = ttl_s
        self.max_items = max_items
        self._seen: OrderedDict[str, float] = OrderedDict()

    def check_and_add(self, key: str) -> bool:
        now = time.monotonic()
        while self._seen and (next(iter(self._seen.values())) < now - self.ttl or len(self._seen) > self.max_items):
            self._seen.popitem(last=False)
        if key in self._seen:
            return False
        self._seen[key] = now
        return True


def create_runner_app(settings: RunnerSettings | None = None, executor: Any = None) -> FastAPI:
    settings = settings or RunnerSettings()
    configure_logging("INFO")

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if app.state.executor is None:
            from prreview.sandbox.runner.executor import DockerExecutor

            app.state.executor = DockerExecutor(settings)
        removed = await run_in_threadpool(app.state.executor.janitor)
        log.info("sandbox_runner_ready", runtime=getattr(app.state.executor, "runtime", "?"), janitor_removed=removed)
        yield

    app = FastAPI(title="prreview sandbox runner", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.executor = executor
    app.state.semaphore = asyncio.Semaphore(settings.max_concurrency)
    app.state.replay = ReplayCache()

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {"status": "ok", "runtime": getattr(app.state.executor, "runtime", None)}

    @app.post("/v1/jobs", response_model=JobResponse)
    async def submit(
        request: UploadFile = File(...),
        archive: UploadFile = File(...),
        x_sandbox_timestamp: str | None = Header(default=None),
        x_sandbox_signature: str | None = Header(default=None),
    ) -> JobResponse:
        body = await request.read()
        data = await archive.read(settings.max_archive_bytes + 1)
        if len(data) > settings.max_archive_bytes:
            raise HTTPException(status_code=413, detail="archive too large")
        if not verify_request(
            settings.shared_secret.get_secret_value(), body, data, x_sandbox_timestamp, x_sandbox_signature
        ):
            raise HTTPException(status_code=401, detail="invalid signature")
        try:
            job = JobRequest.model_validate_json(body)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail="invalid job request") from exc
        if not app.state.replay.check_and_add(job.job_id):
            raise HTTPException(status_code=409, detail="replayed job id")
        # Wait briefly for a free slot, then reject: the client retries with backoff within its own budget
        # instead of holding a request open past its timeout while earlier jobs run.
        try:
            async with asyncio.timeout(settings.queue_timeout_s):
                await app.state.semaphore.acquire()
        except TimeoutError:
            log.info("sandbox_runner_busy", job_id=job.job_id)
            raise HTTPException(
                status_code=503, detail="runner busy", headers={"Retry-After": str(BUSY_RETRY_AFTER_S)}
            ) from None
        try:
            log.info("sandbox_job_started", job_id=job.job_id, kind=job.spec.kind, installation=job.installation_id)
            response: JobResponse = await run_in_threadpool(app.state.executor.run_job, job, data)
            log.info(
                "sandbox_job_finished",
                job_id=job.job_id,
                status=response.status,
                duration_s=round(response.duration_s, 2),
            )
            return response
        finally:
            app.state.semaphore.release()

    return app
