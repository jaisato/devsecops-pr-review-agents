"""In-process sandbox client backed by the Docker executor (local development and evals)."""

from __future__ import annotations

import asyncio
import uuid

from prreview.domain.models import SandboxRun
from prreview.sandbox.client import SandboxError
from prreview.sandbox.protocol import JobRequest, StaticScanSpec, TestRunSpec, ToolOutput, complete_static_outputs
from prreview.sandbox.runner.config import RunnerSettings


class LocalDockerSandbox:
    def __init__(self, settings: RunnerSettings | None = None, max_concurrency: int = 2) -> None:
        from prreview.sandbox.runner.executor import DockerExecutor

        self.executor = DockerExecutor(settings or RunnerSettings())
        self.semaphore = asyncio.Semaphore(max_concurrency)

    async def static_scan(self, *, installation_id: int, archive: bytes, spec: StaticScanSpec) -> dict[str, ToolOutput]:
        request = JobRequest(job_id=f"scan-{uuid.uuid4().hex}", installation_id=installation_id, spec=spec)
        async with self.semaphore:
            response = await asyncio.to_thread(self.executor.run_job, request, archive)
        if response.status != "ok" or response.static is None:
            raise SandboxError(f"static scan failed: {response.status} {response.error}")
        return complete_static_outputs(spec, response.static)

    async def run_tests(self, *, installation_id: int, archive: bytes, spec: TestRunSpec) -> SandboxRun:
        request = JobRequest(job_id=f"test-{uuid.uuid4().hex}", installation_id=installation_id, spec=spec)
        async with self.semaphore:
            response = await asyncio.to_thread(self.executor.run_job, request, archive)
        if response.tests is not None:
            return response.tests
        return SandboxRun(snapshot=spec.snapshot, install_ok=False, error=response.error or response.status)
