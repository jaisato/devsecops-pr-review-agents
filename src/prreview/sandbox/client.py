"""Worker-side sandbox client. The worker never executes repository code itself."""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Awaitable, Callable
from typing import Protocol

import httpx
from pydantic import ValidationError

from prreview.domain.models import SandboxRun
from prreview.logging import get_logger
from prreview.sandbox.protocol import (
    JobRequest,
    JobResponse,
    StaticScanSpec,
    TestRunSpec,
    ToolOutput,
    complete_static_outputs,
    job_budget_s,
    sign_request,
)

log = get_logger(__name__)

# Container start/stop, archive copies and the runner's own queue wait, on top of the job's timeouts.
RESPONSE_MARGIN_S = 120.0
BUSY_STATUS = frozenset({429, 503})
FIRST_RETRY_DELAY_S = 2.0
MAX_RETRY_DELAY_S = 30.0


class SandboxError(RuntimeError):
    """The sandbox could not produce a result; callers degrade (partial review) instead of failing."""


class SandboxBusyError(SandboxError):
    """The runner stayed busy or unreachable for the whole retry budget."""


class SandboxTimeoutError(SandboxError):
    """No response within the job's time budget."""


class SandboxClient(Protocol):
    async def static_scan(
        self, *, installation_id: int, archive: bytes, spec: StaticScanSpec
    ) -> dict[str, ToolOutput]: ...

    async def run_tests(self, *, installation_id: int, archive: bytes, spec: TestRunSpec) -> SandboxRun: ...


def _retry_after(resp: httpx.Response) -> float | None:
    try:
        return min(MAX_RETRY_DELAY_S, max(1.0, float(resp.headers.get("Retry-After", ""))))
    except ValueError:
        return None


class HttpSandboxClient:
    """Signed requests to the runner. Every transport, protocol or validation problem becomes a SandboxError.

    The runner answers 503 while all its slots are taken; the client retries (also while the runner is
    unreachable, e.g. restarting) for at most ``busy_timeout_s``, then gives up. Each attempt waits for its
    response at most the job's own time limits plus a margin, capped by ``timeout_s``.
    """

    def __init__(
        self,
        base_url: str,
        secret: str,
        *,
        timeout_s: float = 900.0,
        busy_timeout_s: float = 240.0,
        transport: httpx.AsyncBaseTransport | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.secret = secret
        self.timeout_s = timeout_s
        self.busy_timeout_s = busy_timeout_s
        self.transport = transport
        self._sleep = sleep
        self._clock = clock

    def response_timeout_s(self, spec: StaticScanSpec | TestRunSpec) -> float:
        return min(self.timeout_s, job_budget_s(spec) + RESPONSE_MARGIN_S)

    def max_duration_s(self, spec: StaticScanSpec | TestRunSpec) -> float:
        """Upper bound of one call: retries while the runner is busy plus one complete attempt."""
        return self.busy_timeout_s + self.response_timeout_s(spec)

    async def _post(self, request: JobRequest, archive: bytes, limits: httpx.Timeout) -> httpx.Response:
        body = request.model_dump_json().encode()
        ts, signature = sign_request(self.secret, body, archive)
        async with httpx.AsyncClient(timeout=limits, transport=self.transport) as client:
            return await client.post(
                f"{self.base_url}/v1/jobs",
                files={
                    "request": ("request.json", body, "application/json"),
                    "archive": ("archive.tar.gz", archive, "application/gzip"),
                },
                headers={"X-Sandbox-Timestamp": ts, "X-Sandbox-Signature": signature},
            )

    async def _submit(
        self, prefix: str, installation_id: int, spec: StaticScanSpec | TestRunSpec, archive: bytes
    ) -> JobResponse:
        limits = httpx.Timeout(self.response_timeout_s(spec), connect=10.0)
        deadline = self._clock() + self.busy_timeout_s
        delay = FIRST_RETRY_DELAY_S
        while True:
            # A fresh job id and signature per attempt: a retry is never a replay nor a stale request.
            request = JobRequest(job_id=f"{prefix}-{uuid.uuid4().hex}", installation_id=installation_id, spec=spec)
            retry_after: float | None = None
            problem = ""
            try:
                resp = await self._post(request, archive, limits)
            except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
                problem = f"unreachable ({exc.__class__.__name__})"
            except httpx.TimeoutException as exc:
                raise SandboxTimeoutError(f"no response from the sandbox runner ({exc.__class__.__name__})") from exc
            except httpx.HTTPError as exc:
                raise SandboxError(f"sandbox runner request failed ({exc.__class__.__name__})") from exc
            else:
                if resp.status_code in BUSY_STATUS:
                    problem = f"busy (HTTP {resp.status_code})"
                    retry_after = _retry_after(resp)
                elif resp.status_code != 200:
                    raise SandboxError(f"sandbox runner returned HTTP {resp.status_code}: {resp.text[:300]}")
                else:
                    try:
                        response = JobResponse.model_validate_json(resp.content)
                    except ValidationError as exc:
                        raise SandboxError("sandbox runner returned an invalid response") from exc
                    if response.job_id != request.job_id:
                        raise SandboxError("sandbox runner answered for another job")
                    return response
            wait = retry_after if retry_after is not None else delay
            if self._clock() + wait > deadline:
                raise SandboxBusyError(f"sandbox runner {problem} for {self.busy_timeout_s:.0f}s")
            log.info("sandbox_runner_retry", problem=problem, wait_s=wait)
            await self._sleep(wait)
            delay = min(MAX_RETRY_DELAY_S, delay * 2)

    async def static_scan(self, *, installation_id: int, archive: bytes, spec: StaticScanSpec) -> dict[str, ToolOutput]:
        response = await self._submit("scan", installation_id, spec, archive)
        if response.status != "ok" or response.static is None:
            raise SandboxError(f"static scan failed: {response.status} {response.error}")
        return complete_static_outputs(spec, response.static)

    async def run_tests(self, *, installation_id: int, archive: bytes, spec: TestRunSpec) -> SandboxRun:
        response = await self._submit("test", installation_id, spec, archive)
        if response.tests is not None:
            return response.tests
        return SandboxRun(
            snapshot=spec.snapshot,
            install_ok=False,
            timed_out=response.status == "timeout",
            error=response.error or response.status,
        )
