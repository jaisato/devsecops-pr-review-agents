"""Plumbing shared by the benchmark and the red team: sandbox and LLM set-up plus failure recording.

The review graph degrades gracefully in production (SAST skipped, tests not verified, LLM
unavailable) and still publishes a partial review. An evaluation must not score such a run as
if the system had worked, so every tolerated infrastructure failure is recorded here and the
case is reported as an error instead of a silent zero.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, SecretStr

from prreview.config import Settings
from prreview.domain.models import SandboxRun
from prreview.llm.client import CostMeter, LLMClient, LLMResult, Tier
from prreview.sandbox.client import SandboxClient
from prreview.sandbox.protocol import StaticScanSpec, TestRunSpec, ToolOutput
from prreview.tools import parse_tool_outputs

SandboxKind = Literal["docker", "fake"]

# Tool notes that are not failures: the tool had nothing to scan (e.g. Bandit on a TypeScript-only PR).
_BENIGN_TOOL_NOTES = ("no matching files",)
# Graph error markers meaning a stage was skipped; a safety net for failures that never reach the wrappers.
_SKIPPED_STAGE_MARKERS = ("SAST skipped", "tests not verified", "base snapshot run failed")
_CREDENTIALS = {
    "google_genai": "google_api_key",
    "google_vertexai": "vertex_project",
    "openai": "openai_api_key",
    "anthropic": "anthropic_api_key",
}


def describe(exc: BaseException) -> str:
    return f"{exc.__class__.__name__}: {str(exc)[:200]}"


def make_sandbox(kind: SandboxKind) -> SandboxClient:
    """``fake`` runs no SAST tool and no test (plumbing checks); ``docker`` runs the real images."""
    if kind == "fake":
        from prreview.sandbox.fake import FakeSandbox

        return FakeSandbox()
    from prreview.sandbox.local import LocalDockerSandbox
    from prreview.sandbox.runner.config import RunnerSettings

    return LocalDockerSandbox(RunnerSettings(allow_runc=True))


def sandbox_label(kind: SandboxKind, sandbox: SandboxClient) -> str:
    if kind == "fake":
        return "fake (no SAST tool or test executed)"
    return f"docker ({getattr(getattr(sandbox, 'executor', None), 'runtime', '?')})"


def llm_credentials_problem(settings: Settings) -> str | None:
    """Real-LLM runs need the provider credential; an empty secret (unset CI secret) counts as missing."""
    field = _CREDENTIALS.get(settings.llm_provider)
    if field is None:
        return f"PRREVIEW_LLM_PROVIDER={settings.llm_provider!r} is not a real LLM provider"
    value = getattr(settings, field, None)
    raw = value.get_secret_value() if isinstance(value, SecretStr) else value
    if not str(raw or "").strip():
        return f"PRREVIEW_{field.upper()} is unset or empty"
    return None


def skipped_stages(state: dict[str, Any]) -> list[str]:
    return [e for e in state.get("errors", []) or [] if any(marker in e for marker in _SKIPPED_STAGE_MARKERS)]


class RecordingLLM:
    """Delegates to an LLM client and records every failed call (the graph tolerates them)."""

    def __init__(self, inner: LLMClient, failures: list[str]) -> None:
        self.inner = inner
        self.meter: CostMeter = inner.meter
        self.failures = failures

    async def structured[T: BaseModel](
        self,
        *,
        task: str,
        tier: Tier,
        system: str,
        user: str,
        schema: type[T],
        metadata: dict[str, Any] | None = None,
    ) -> LLMResult[T]:
        try:
            return await self.inner.structured(
                task=task, tier=tier, system=system, user=user, schema=schema, metadata=metadata
            )
        except Exception as exc:
            self.failures.append(f"llm {task}: {describe(exc)}")
            raise


def with_injected_llm(settings: Settings) -> Settings:
    """The harnesses pass their LLM explicitly (oracle, adversarial, real); PRREVIEW_LLM_PROVIDER=none from a local
    .env must not switch those runs to the static-analysis-only route. SAST-only runs use their own flag."""
    return settings.model_copy(update={"llm_provider": "fake"}) if settings.llm_provider == "none" else settings


class RecordingSandbox:
    """Delegates to a sandbox and records skipped or broken SAST tools and failed test jobs."""

    def __init__(self, inner: SandboxClient, failures: list[str]) -> None:
        self.inner = inner
        self.failures = failures

    async def static_scan(self, *, installation_id: int, archive: bytes, spec: StaticScanSpec) -> dict[str, ToolOutput]:
        try:
            outputs = await self.inner.static_scan(installation_id=installation_id, archive=archive, spec=spec)
        except Exception as exc:
            self.failures.append(f"sandbox static scan: {describe(exc)}")
            raise
        _, tool_errors = parse_tool_outputs(outputs)
        self.failures.extend(
            f"sandbox {error}" for error in tool_errors if not any(note in error for note in _BENIGN_TOOL_NOTES)
        )
        return outputs

    async def run_tests(self, *, installation_id: int, archive: bytes, spec: TestRunSpec) -> SandboxRun:
        try:
            run = await self.inner.run_tests(installation_id=installation_id, archive=archive, spec=spec)
        except Exception as exc:
            self.failures.append(f"sandbox {spec.snapshot} test run: {describe(exc)}")
            raise
        if run.error:
            self.failures.append(f"sandbox {spec.snapshot} test run: {run.error}")
        elif not run.install_ok:
            self.failures.append(f"sandbox {spec.snapshot} test run: dependency installation failed")
        elif run.timed_out:
            self.failures.append(f"sandbox {spec.snapshot} test run: timed out")
        return run


__all__ = [
    "RecordingLLM",
    "RecordingSandbox",
    "SandboxKind",
    "describe",
    "llm_credentials_problem",
    "make_sandbox",
    "sandbox_label",
    "skipped_stages",
    "with_injected_llm",
]
