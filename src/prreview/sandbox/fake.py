"""Deterministic sandbox double for tests and offline evaluation."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from prreview.domain.models import SandboxRun, TestCaseResult, TestOutcome
from prreview.sandbox.protocol import StaticScanSpec, TestRunSpec, ToolOutput

TestRunner = Callable[[TestRunSpec, bytes], SandboxRun]


def all_pass(spec: TestRunSpec, _archive: bytes) -> SandboxRun:
    return SandboxRun(
        snapshot=spec.snapshot,
        install_ok=True,
        exit_code=0,
        cases=[
            TestCaseResult(test_id=f"{path}::test", file=path, outcome=TestOutcome.PASSED) for path in spec.test_files
        ],
    )


class FakeSandbox:
    def __init__(
        self,
        static_outputs: dict[str, ToolOutput] | Callable[[StaticScanSpec, bytes], dict[str, ToolOutput]] | None = None,
        test_runner: TestRunner | None = None,
    ) -> None:
        self.static_outputs = static_outputs or {}
        self.test_runner = test_runner or all_pass
        self.static_calls: list[StaticScanSpec] = []
        self.test_calls: list[TestRunSpec] = []

    async def static_scan(self, *, installation_id: int, archive: bytes, spec: StaticScanSpec) -> dict[str, ToolOutput]:
        self.static_calls.append(spec)
        if callable(self.static_outputs):
            return self.static_outputs(spec, archive)
        return dict(self.static_outputs)

    async def run_tests(self, *, installation_id: int, archive: bytes, spec: TestRunSpec) -> SandboxRun:
        self.test_calls.append(spec)
        return self.test_runner(spec, archive)

    def summary(self) -> dict[str, Any]:
        return {"static_calls": len(self.static_calls), "test_calls": len(self.test_calls)}
