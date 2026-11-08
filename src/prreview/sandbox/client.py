"""Worker-side sandbox client. The worker never executes repository code itself."""

from __future__ import annotations

import uuid
from typing import Protocol

import httpx

from prreview.domain.models import SandboxRun
from prreview.sandbox.protocol import (
    JobRequest,
    JobResponse,
    StaticScanSpec,
    TestRunSpec,
    ToolOutput,
    complete_static_outputs,
    sign_request,
)


class SandboxError(RuntimeError):
    pass


class SandboxClient(Protocol):
    async def static_scan(
        self, *, installation_id: int, archive: bytes, spec: StaticScanSpec
    ) -> dict[str, ToolOutput]: ...

    async def run_tests(self, *, installation_id: int, archive: bytes, spec: TestRunSpec) -> SandboxRun: ...


class HttpSandboxClient:
    def __init__(
        self, base_url: str, secret: str, *, timeout_s: float = 900.0, transport: httpx.AsyncBaseTransport | None = None
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.secret = secret
        self.timeout = httpx.Timeout(timeout_s, connect=10.0)
        self.transport = transport

    async def _submit(self, request: JobRequest, archive: bytes) -> JobResponse:
        body = request.model_dump_json().encode()
        ts, signature = sign_request(self.secret, body, archive)
        async with httpx.AsyncClient(timeout=self.timeout, transport=self.transport) as client:
            resp = await client.post(
                f"{self.base_url}/v1/jobs",
                files={
                    "request": ("request.json", body, "application/json"),
                    "archive": ("archive.tar.gz", archive, "application/gzip"),
                },
                headers={"X-Sandbox-Timestamp": ts, "X-Sandbox-Signature": signature},
            )
        if resp.status_code != 200:
            raise SandboxError(f"sandbox runner returned HTTP {resp.status_code}: {resp.text[:300]}")
        return JobResponse.model_validate_json(resp.content)

    async def static_scan(self, *, installation_id: int, archive: bytes, spec: StaticScanSpec) -> dict[str, ToolOutput]:
        request = JobRequest(job_id=f"scan-{uuid.uuid4().hex}", installation_id=installation_id, spec=spec)
        response = await self._submit(request, archive)
        if response.status != "ok" or response.static is None:
            raise SandboxError(f"static scan failed: {response.status} {response.error}")
        return complete_static_outputs(spec, response.static)

    async def run_tests(self, *, installation_id: int, archive: bytes, spec: TestRunSpec) -> SandboxRun:
        request = JobRequest(job_id=f"test-{uuid.uuid4().hex}", installation_id=installation_id, spec=spec)
        response = await self._submit(request, archive)
        if response.tests is not None:
            return response.tests
        return SandboxRun(
            snapshot=spec.snapshot,
            install_ok=False,
            timed_out=response.status == "timeout",
            error=response.error or response.status,
        )
