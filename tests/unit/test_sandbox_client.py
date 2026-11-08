"""HttpSandboxClient failure handling and runner admission control (no Docker needed)."""

from __future__ import annotations

import asyncio
import re
import threading

import httpx
import pytest
from pydantic import SecretStr

from prreview.domain.models import SandboxRun
from prreview.sandbox.client import (
    RESPONSE_MARGIN_S,
    HttpSandboxClient,
    SandboxBusyError,
    SandboxError,
    SandboxTimeoutError,
)
from prreview.sandbox.protocol import JobRequest, JobResponse, StaticScanSpec, TestRunSpec, ToolOutput
from prreview.sandbox.runner.app import create_runner_app
from prreview.sandbox.runner.config import RunnerSettings

SPEC = StaticScanSpec(paths=["a.py"])


class FakeTime:
    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []

    def clock(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def _job_id(request: httpx.Request) -> str:
    match = re.search(rb'"job_id":"([^"]+)"', request.content)
    assert match is not None
    return match.group(1).decode()


def _client(handler, fake: FakeTime | None = None, **kwargs) -> HttpSandboxClient:
    fake = fake or FakeTime()
    return HttpSandboxClient(
        "http://runner",
        "s3cret",
        transport=httpx.MockTransport(handler),
        sleep=fake.sleep,
        clock=fake.clock,
        **kwargs,
    )


def _ok(request: httpx.Request, **fields) -> httpx.Response:
    response = JobResponse(job_id=_job_id(request), status="ok", **fields)
    return httpx.Response(200, content=response.model_dump_json())


@pytest.mark.parametrize(
    ("exc", "expected"),
    [
        (httpx.ReadTimeout("read timed out"), SandboxTimeoutError),
        (httpx.WriteTimeout("write timed out"), SandboxTimeoutError),
        (httpx.RemoteProtocolError("server disconnected"), SandboxError),
        (httpx.ReadError("connection reset"), SandboxError),
    ],
)
async def test_transport_failures_become_sandbox_errors(exc, expected):
    def handler(request: httpx.Request) -> httpx.Response:
        raise exc

    with pytest.raises(expected):
        await _client(handler).static_scan(installation_id=1, archive=b"tar", spec=SPEC)


async def test_unreachable_runner_is_retried_with_backoff_then_reported_as_busy():
    fake = FakeTime()
    attempts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        attempts.append(_job_id(request))
        raise httpx.ConnectError("connection refused")

    with pytest.raises(SandboxBusyError, match="unreachable"):
        await _client(handler, fake, busy_timeout_s=60).run_tests(
            installation_id=1, archive=b"tar", spec=TestRunSpec(ecosystem="python", framework="pytest")
        )
    assert fake.sleeps == [2.0, 4.0, 8.0, 16.0, 30.0]
    assert len(attempts) == 6 and len(set(attempts)) == 6


async def test_busy_runner_is_retried_with_a_fresh_signed_job():
    fake = FakeTime()
    seen: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((_job_id(request), request.headers["X-Sandbox-Signature"]))
        if len(seen) == 1:
            return httpx.Response(503, headers={"Retry-After": "7"}, json={"detail": "runner busy"})
        return _ok(request, static={"bandit": ToolOutput(exit_code=0, stdout='{"results": []}')})

    outputs = await _client(handler, fake).static_scan(installation_id=1, archive=b"tar", spec=SPEC)
    assert fake.sleeps == [7.0]
    (first_id, first_sig), (second_id, second_sig) = seen
    assert first_id != second_id and first_sig != second_sig
    assert outputs["bandit"].exit_code == 0
    # Scanners the runner did not report on are failures, not clean scans.
    assert outputs["opengrep"].error == outputs["gitleaks"].error == "no result returned by the sandbox runner"


async def test_busy_for_too_long_gives_up():
    fake = FakeTime()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429)

    with pytest.raises(SandboxBusyError, match="busy"):
        await _client(handler, fake, busy_timeout_s=10).static_scan(installation_id=1, archive=b"tar", spec=SPEC)
    assert sum(fake.sleeps) <= 10


@pytest.mark.parametrize(
    ("response", "match"),
    [
        (httpx.Response(200, content=b"<html>proxy error</html>"), "invalid response"),
        (httpx.Response(200, json={"job_id": "x", "status": "weird"}), "invalid response"),
        (httpx.Response(500, text="boom"), "HTTP 500"),
    ],
)
async def test_bad_runner_responses_become_sandbox_errors(response, match):
    with pytest.raises(SandboxError, match=match):
        await _client(lambda request: response).static_scan(installation_id=1, archive=b"tar", spec=SPEC)


async def test_response_for_another_job_is_rejected():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=JobResponse(job_id="scan-someone-else", status="ok").model_dump_json())

    with pytest.raises(SandboxError, match="another job"):
        await _client(handler).static_scan(installation_id=1, archive=b"tar", spec=SPEC)


def test_response_timeout_covers_the_job_and_is_capped():
    client = HttpSandboxClient("http://runner", "s", timeout_s=900, busy_timeout_s=240)
    tests = TestRunSpec(ecosystem="node", framework="vitest", install_timeout_s=420, test_timeout_s=240)
    assert client.response_timeout_s(StaticScanSpec(timeout_s=300)) == 300 + RESPONSE_MARGIN_S
    assert client.response_timeout_s(tests) == 420 + 240 + RESPONSE_MARGIN_S
    assert client.response_timeout_s(tests.model_copy(update={"install": False})) == 240 + RESPONSE_MARGIN_S
    assert client.response_timeout_s(tests.model_copy(update={"install_timeout_s": 1200})) == 900
    assert client.max_duration_s(StaticScanSpec(timeout_s=300)) == 240 + 300 + RESPONSE_MARGIN_S


class BlockingExecutor:
    runtime = "fake"

    def __init__(self) -> None:
        self.started = threading.Event()
        self.release = threading.Event()

    def janitor(self) -> int:
        return 0

    def run_job(self, request: JobRequest, archive: bytes) -> JobResponse:
        self.started.set()
        self.release.wait(10)
        return JobResponse(job_id=request.job_id, status="ok", tests=SandboxRun(snapshot="head", install_ok=True))


async def test_runner_rejects_requests_it_cannot_start_soon_instead_of_queueing_them():
    executor = BlockingExecutor()
    settings = RunnerSettings(_env_file=None, shared_secret=SecretStr("s3cret"), max_concurrency=1, queue_timeout_s=0.2)  # type: ignore[call-arg]
    transport = httpx.ASGITransport(app=create_runner_app(settings, executor=executor))
    spec = TestRunSpec(ecosystem="python", framework="pytest")
    first = HttpSandboxClient("http://runner", "s3cret", transport=transport)
    fake = FakeTime()
    second = HttpSandboxClient(
        "http://runner", "s3cret", transport=transport, busy_timeout_s=5, sleep=fake.sleep, clock=fake.clock
    )

    running = asyncio.create_task(first.run_tests(installation_id=1, archive=b"tar", spec=spec))
    await asyncio.to_thread(executor.started.wait, 5)
    with pytest.raises(SandboxBusyError, match=r"busy \(HTTP 503\)"):
        await second.run_tests(installation_id=1, archive=b"tar", spec=spec)
    assert fake.sleeps == []  # Retry-After (10 s) exceeds the 5 s budget: give up at once
    executor.release.set()
    assert (await running).install_ok
    # The slot is free again.
    assert (await second.run_tests(installation_id=1, archive=b"tar", spec=spec)).install_ok
