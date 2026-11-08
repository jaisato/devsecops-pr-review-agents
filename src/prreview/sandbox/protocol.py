"""Wire protocol between the review worker and the sandbox runner VM.

Requests are authenticated with HMAC-SHA256 over a timestamp, the job JSON and the
archive digest; the runner rejects stale timestamps and replayed job ids.
"""

from __future__ import annotations

import hashlib
import hmac
import time
from typing import Annotated, Literal

from pydantic import BaseModel, Field

from prreview.domain.models import Language, SandboxRun

MAX_SKEW_S = 300


class ToolOutput(BaseModel):
    exit_code: int | None = None
    stdout: str = ""
    stderr_tail: str = ""
    duration_s: float = 0.0
    error: str | None = None


class StaticScanSpec(BaseModel):
    kind: Literal["static_scan"] = "static_scan"
    paths: list[str] = Field(default_factory=list, max_length=500)
    languages: list[Language] = Field(default_factory=list)
    dependency_files: list[str] = Field(default_factory=list, max_length=50)
    tools: list[str] = Field(default_factory=lambda: ["bandit", "opengrep", "gitleaks", "osv", "trojan_source"])
    timeout_s: int = Field(default=300, ge=10, le=900)


class TestRunSpec(BaseModel):
    kind: Literal["run_tests"] = "run_tests"
    snapshot: Literal["head", "base"] = "head"
    ecosystem: Literal["python", "node"]
    framework: Literal["pytest", "vitest", "jest", "node-test"]
    package_manager: str | None = None
    typescript: bool = False
    test_files: dict[str, str] = Field(default_factory=dict)
    changed_lines: dict[str, list[int]] = Field(default_factory=dict)
    python_paths: list[str] = Field(default_factory=list)
    install: bool = True
    install_timeout_s: int = Field(default=420, ge=10, le=1200)
    test_timeout_s: int = Field(default=240, ge=10, le=900)


JobSpec = Annotated[StaticScanSpec | TestRunSpec, Field(discriminator="kind")]


class JobRequest(BaseModel):
    job_id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{8,120}$")
    installation_id: int
    spec: JobSpec


class JobResponse(BaseModel):
    job_id: str
    status: Literal["ok", "error", "timeout", "rejected"]
    static: dict[str, ToolOutput] | None = None
    tests: SandboxRun | None = None
    error: str | None = None
    duration_s: float = 0.0


def job_budget_s(spec: StaticScanSpec | TestRunSpec) -> int:
    """Longest time the runner may spend executing this job (container timeouts), queueing excluded."""
    if isinstance(spec, StaticScanSpec):
        return spec.timeout_s
    return (spec.install_timeout_s if spec.install else 0) + spec.test_timeout_s


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def signature_payload(timestamp: str, request_json: bytes, archive: bytes) -> bytes:
    return f"{timestamp}.{_digest(request_json)}.{_digest(archive)}".encode()


def sign_request(secret: str, request_json: bytes, archive: bytes, timestamp: int | None = None) -> tuple[str, str]:
    ts = str(int(timestamp if timestamp is not None else time.time()))
    mac = hmac.new(secret.encode(), signature_payload(ts, request_json, archive), hashlib.sha256)
    return ts, mac.hexdigest()


def verify_request(
    secret: str,
    request_json: bytes,
    archive: bytes,
    timestamp: str | None,
    signature: str | None,
    *,
    now: float | None = None,
) -> bool:
    if not timestamp or not signature or not timestamp.isdigit():
        return False
    if abs((now or time.time()) - int(timestamp)) > MAX_SKEW_S:
        return False
    expected = hmac.new(
        secret.encode(), signature_payload(timestamp, request_json, archive), hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, signature)
