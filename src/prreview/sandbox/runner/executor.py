"""Docker/gVisor executor: one throw-away, capped workspace and hardened containers per job."""

from __future__ import annotations

import contextlib
import io
import json
import math
import tarfile
import time
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError

from prreview.domain.models import SandboxRun
from prreview.logging import get_logger
from prreview.sandbox.protocol import (
    SANDBOX_STATIC_TOOLS,
    JobRequest,
    JobResponse,
    StaticScanSpec,
    TestRunSpec,
    ToolOutput,
    job_budget_s,
)
from prreview.sandbox.runner import reports
from prreview.sandbox.runner.archive import ArchiveError, make_tar, read_regular_file, repack, safe_relpath
from prreview.sandbox.runner.config import RunnerSettings

log = get_logger(__name__)
LABEL = "prreview.sandbox"
STATIC_TOOLS = SANDBOX_STATIC_TOOLS
# The scanner driver stops its tools a few seconds before spec.timeout_s and then writes its statuses.
STATIC_GRACE_S = 30
STATUS_MAX_BYTES = 64 * 1024
STDERR_MAX_BYTES = 256 * 1024
MAX_TOOL_WARNINGS = 20
# Docker unmounts a tmpfs volume, discarding its content, as soon as no running container uses it: the
# helper container keeps the workspace mounted for the whole job.
HELPER_LIFETIME_MARGIN_S = 900


class ScanStatus(BaseModel):
    """``<tool>.status`` written by sandbox_images/tools/static_scan.py."""

    state: Literal["ok", "skipped", "failed"]
    exit_code: int | None = None
    error: str | None = None
    reason: str | None = None
    warnings: list[str] = Field(default_factory=list)
    duration_s: float = 0.0


@dataclass
class ContainerResult:
    exit_code: int | None
    timed_out: bool
    logs: str
    duration_s: float


class DockerExecutor:
    def __init__(self, settings: RunnerSettings, client: Any = None) -> None:
        import docker

        self.settings = settings
        self.client = client or docker.from_env()
        runtimes = self.client.info().get("Runtimes", {})
        if settings.runtime not in runtimes:
            if not settings.allow_runc:
                raise RuntimeError(
                    f"container runtime {settings.runtime!r} is not available (found {sorted(runtimes)})"
                )
            log.warning("sandbox_runtime_fallback", wanted=settings.runtime, using="runc")
            self.runtime = "runc"
        else:
            self.runtime = settings.runtime

    # ------------------------------------------------------------------ public API
    def run_job(self, request: JobRequest, archive: bytes) -> JobResponse:
        started = time.monotonic()
        spec = request.spec
        try:
            extra = spec.test_files if isinstance(spec, TestRunSpec) else None
            payload = repack(
                archive,
                uid=self.settings.work_uid,
                extra_files=extra,
                max_archive_bytes=self.settings.max_archive_bytes,
                max_extracted_bytes=self.settings.max_extracted_bytes,
                max_files=self.settings.max_files,
            )
        except (ArchiveError, tarfile.TarError) as exc:
            return JobResponse(
                job_id=request.job_id, status="rejected", error=str(exc), duration_s=time.monotonic() - started
            )

        volume = helper = None
        try:
            volume = self._workspace(request.job_id)
            helper = self._helper(request.job_id, volume.name, lifetime_s=job_budget_s(spec) + HELPER_LIFETIME_MARGIN_S)
            helper.put_archive("/work", payload)
            if isinstance(spec, StaticScanSpec):
                static = self._static_scan(request.job_id, spec, volume.name, helper)
                return JobResponse(
                    job_id=request.job_id, status="ok", static=static, duration_s=time.monotonic() - started
                )
            tests = self._run_tests(request.job_id, spec, volume.name, helper)
            status = "timeout" if tests.timed_out else "ok"
            return JobResponse(job_id=request.job_id, status=status, tests=tests, duration_s=time.monotonic() - started)
        except Exception as exc:
            log.exception("sandbox_job_failed", job_id=request.job_id)
            return JobResponse(
                job_id=request.job_id,
                status="error",
                error=exc.__class__.__name__,
                duration_s=time.monotonic() - started,
            )
        finally:
            self._cleanup(helper, volume)

    def janitor(self, max_age_s: int = 3600) -> int:
        """Remove leftovers from crashed jobs (labelled containers and volumes)."""
        removed = 0
        for container in self.client.containers.list(all=True, filters={"label": LABEL}):
            with contextlib.suppress(Exception):
                container.remove(force=True)
                removed += 1
        for volume in self.client.volumes.list(filters={"label": LABEL}):
            with contextlib.suppress(Exception):
                volume.remove(force=True)
                removed += 1
        return removed

    # ------------------------------------------------------------------ internals
    def _hardening(self, volume: str) -> dict[str, Any]:
        s = self.settings
        return {
            "runtime": self.runtime,
            "user": f"{s.work_uid}:{s.work_uid}",
            "read_only": True,
            "tmpfs": {"/tmp": "rw,noexec,nosuid,nodev,size=512m"},  # noqa: S108 - container-internal tmpfs  # nosec B108
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"],
            "mem_limit": s.memory,
            "memswap_limit": s.memory,
            "nano_cpus": int(s.cpus * 1e9),
            "pids_limit": s.pids_limit,
            "ulimits": [
                {"Name": "nofile", "Soft": 4096, "Hard": 4096},
                {"Name": "fsize", "Soft": 1 << 30, "Hard": 1 << 30},
            ],
            "volumes": {volume: {"bind": "/work", "mode": "rw"}},
            "working_dir": "/work/src",
            "labels": {LABEL: "1"},
            "init": True,
            "detach": True,
        }

    def _workspace(self, job_id: str) -> Any:
        """A tmpfs volume capped in bytes and inodes: a job can fill its workspace, never the host disk."""
        s = self.settings
        options = (
            f"size={s.workspace_size},nr_inodes={s.workspace_inodes},uid={s.work_uid},gid={s.work_uid},"
            "mode=0755,nosuid,nodev"
        )
        return self.client.volumes.create(
            name=f"sbx-{job_id}"[:60],
            driver="local",
            driver_opts={"type": "tmpfs", "device": "tmpfs", "o": options},
            labels={LABEL: "1"},
        )

    def _helper(self, job_id: str, volume: str, lifetime_s: int) -> Any:
        """Keeps the workspace mounted and copies files in and out of it; runs nothing but ``sleep``."""
        options = {
            **self._hardening(volume),
            # Under gVisor the sandbox kernel (a multi-threaded Go process) runs inside this container's
            # cgroup, so its threads and memory count against these limits even though `sleep` needs neither.
            "mem_limit": "256m",
            "memswap_limit": "256m",
            "nano_cpus": int(0.25e9),
            "pids_limit": 128,
            "working_dir": "/work",
            "labels": {LABEL: "1", "prreview.job": job_id},
        }
        return self.client.containers.run(
            self.settings.image_tools,
            command=["sleep", str(lifetime_s)],
            network_mode="none",
            name=f"sbx-helper-{job_id}"[:60],
            **options,
        )

    def _workspace_full(self, helper: Any) -> str | None:
        """Explain a failure caused by the workspace quota (bytes or inodes), if that is what happened."""
        try:
            result = helper.exec_run(["stat", "-f", "-c", "%S %b %a %c %d", "/work"])
            if result.exit_code != 0:
                return None
            block, blocks, available, inodes, free_inodes = (int(x) for x in result.output.decode().split())
        except Exception:
            return None
        if available * block < max(1 << 20, blocks * block // 200):
            return f"workspace full: the job used its whole {self.settings.workspace_size} disk quota"
        if inodes and free_inodes < max(16, inodes // 200):
            return f"workspace full: the job used all {inodes} files of its disk quota"
        return None

    def _run(
        self, image: str, command: list[str], *, volume: str, network: str, env: dict[str, str], timeout: int, name: str
    ) -> ContainerResult:
        started = time.monotonic()
        base_env = {"HOME": "/work/.home", "XDG_CACHE_HOME": "/work/.cache", "CI": "1", "TZ": "UTC", "LANG": "C.UTF-8"}
        container = self.client.containers.run(
            image,
            command=command,
            environment={**base_env, **env},
            network_mode=network,
            name=name[:60],
            **self._hardening(volume),
        )
        timed_out = False
        exit_code: int | None = None
        try:
            result = container.wait(timeout=timeout)
            exit_code = int(result.get("StatusCode", -1))
        except Exception:
            timed_out = True
            with contextlib.suppress(Exception):
                container.kill()
        try:
            logs = container.logs(stdout=True, stderr=True, tail=200).decode("utf-8", errors="replace")
        except Exception:
            logs = ""
        with contextlib.suppress(Exception):
            container.remove(force=True)
        return ContainerResult(
            exit_code=exit_code, timed_out=timed_out, logs=logs[-6000:], duration_s=time.monotonic() - started
        )

    def _fetch(self, helper: Any, name: str, max_bytes: int) -> tuple[bytes | None, str]:
        """Read ``/work/out/<name>`` (regular files only, at most ``max_bytes``); returns (data, problem)."""
        too_large = f"larger than the {max_bytes}-byte limit"
        try:
            stream, stat = helper.get_archive(f"/work/out/{name}")
        except Exception as exc:
            return None, "missing" if getattr(exc, "status_code", None) == 404 else "unreadable"
        if isinstance(stat, dict) and int(stat.get("size") or 0) > max_bytes:
            return None, too_large
        buffer = io.BytesIO()
        size = 0
        for chunk in stream:
            size += len(chunk)
            if size > max_bytes + 1024 * 1024:
                return None, too_large
            buffer.write(chunk)
        try:
            data = read_regular_file(buffer.getvalue(), name, max_bytes)
        except tarfile.TarError:
            return None, "unreadable"
        return (data, "") if data is not None else (None, f"not a regular file or {too_large}")

    def _read(self, helper: Any, name: str) -> bytes | None:
        return self._fetch(helper, name, self.settings.max_report_bytes)[0]

    def _static_scan(self, job_id: str, spec: StaticScanSpec, volume: str, helper: Any) -> dict[str, ToolOutput]:
        tools = [t for t in STATIC_TOOLS if t in spec.tools]
        if not tools:
            return {}
        request = {
            "tools": tools,
            "sast_paths": [safe_relpath(p) for p in spec.paths],
            "secret_paths": None if spec.secret_paths is None else [safe_relpath(p) for p in spec.secret_paths],
            "added_lines": None
            if spec.added_lines is None
            else {safe_relpath(p): [list(r) for r in ranges] for p, ranges in spec.added_lines.items()},
            "timeout_s": spec.timeout_s,
            "max_report_bytes": self.settings.max_report_bytes,
            "jobs": max(1, math.ceil(self.settings.cpus)),
        }
        inputs = make_tar({"in/static_scan.json": json.dumps(request).encode()}, uid=self.settings.work_uid)
        helper.put_archive("/work", inputs)
        result = self._run(
            self.settings.image_tools,
            ["python3", "-I", "/opt/prreview/static_scan.py"],
            volume=volume,
            network="none",
            env={},
            timeout=spec.timeout_s + STATIC_GRACE_S,
            name=f"sbx-scan-{job_id}",
        )
        return {tool: self._tool_output(helper, tool, result) for tool in tools}

    def _tool_output(self, helper: Any, tool: str, result: ContainerResult) -> ToolOutput:
        """Fail closed: anything but a complete status plus a readable report is an error, never a clean scan."""
        stderr, _ = self._fetch(helper, f"{tool}.stderr", STDERR_MAX_BYTES)
        tail = (stderr or b"").decode("utf-8", errors="replace")[-2000:]
        raw, _ = self._fetch(helper, f"{tool}.status", STATUS_MAX_BYTES)
        if raw is None:
            reason = "timed out" if result.timed_out else f"did not finish (scanner exit status {result.exit_code})"
            return ToolOutput(error=reason, stderr_tail=tail, duration_s=result.duration_s)
        try:
            status = ScanStatus.model_validate_json(raw)
        except ValidationError:
            return ToolOutput(error="unreadable scanner status", stderr_tail=tail, duration_s=result.duration_s)
        common: dict[str, Any] = {
            "stderr_tail": tail,
            "warnings": [w[:500] for w in status.warnings[:MAX_TOOL_WARNINGS]],
            "duration_s": status.duration_s,
        }
        if status.state == "skipped":
            return ToolOutput(skipped=(status.reason or "nothing to scan")[:200], **common)
        if status.state == "failed":
            return ToolOutput(exit_code=status.exit_code, error=(status.error or "failed")[:300], **common)
        report, problem = self._fetch(helper, f"{tool}.json", self.settings.max_report_bytes)
        if report is None or not report.strip():
            return ToolOutput(exit_code=status.exit_code, error=f"report {problem or 'empty'}", **common)
        return ToolOutput(exit_code=status.exit_code, stdout=report.decode("utf-8", errors="replace"), **common)

    def _image_for(self, spec: TestRunSpec) -> str:
        return self.settings.image_python if spec.ecosystem == "python" else self.settings.image_node

    def _run_tests(self, job_id: str, spec: TestRunSpec, volume: str, helper: Any) -> SandboxRun:
        image = self._image_for(spec)
        common = {
            "FRAMEWORK": spec.framework,
            "PACKAGE_MANAGER": spec.package_manager or "",
            "TYPESCRIPT": "1" if spec.typescript else "0",
        }
        install_ok = True
        logs = ""
        if spec.install:
            proxy = self.settings.proxy_url
            install = self._run(
                image,
                ["/opt/prreview/install.sh"],
                volume=volume,
                network=self.settings.egress_network,
                env={
                    **common,
                    "HTTP_PROXY": proxy,
                    "HTTPS_PROXY": proxy,
                    "http_proxy": proxy,
                    "https_proxy": proxy,
                    "npm_config_proxy": proxy,
                    "npm_config_https_proxy": proxy,
                    # Node's built-in fetch (corepack downloading Yarn/pnpm) only honours the proxy with this flag.
                    "NODE_USE_ENV_PROXY": "1",
                    "NO_PROXY": "localhost,127.0.0.1",
                },
                timeout=spec.install_timeout_s,
                name=f"sbx-install-{job_id}",
            )
            install_ok = not install.timed_out and install.exit_code in (0, 10)
            logs += f"[install exit={install.exit_code} timeout={install.timed_out}]\n{install.logs[-2500:]}\n"
            if not install_ok:
                return SandboxRun(
                    snapshot=spec.snapshot,
                    install_ok=False,
                    exit_code=install.exit_code,
                    timed_out=install.timed_out,
                    log_tail=logs[-6000:],
                    duration_s=install.duration_s,
                    error=self._workspace_full(helper),
                )
        test_files = [safe_relpath(p) for p in spec.test_files]
        run = self._run(
            image,
            ["/opt/prreview/run_tests.sh"],
            volume=volume,
            network="none",
            env={
                **common,
                "TEST_FILES": "\n".join(test_files),
                "PYTHON_PATHS": "\n".join(safe_relpath(p) if p else "." for p in spec.python_paths),
            },
            timeout=spec.test_timeout_s,
            name=f"sbx-test-{job_id}",
        )
        logs += f"[tests exit={run.exit_code} timeout={run.timed_out}]\n{run.logs[-3500:]}"
        cases = []
        try:
            if junit := self._read(helper, "junit.xml"):
                cases = reports.parse_junit(junit, test_files)
            elif jest := self._read(helper, "jest.json"):
                cases = reports.parse_jest(jest, test_files)
            else:
                for index, test_file in enumerate(test_files):
                    if per_file := self._read(helper, f"junit-{index}.xml"):
                        cases.extend(reports.parse_junit(per_file, [test_file]))
        except Exception as exc:
            logs += f"\n[report parse error: {exc.__class__.__name__}]"
        coverage = None
        try:
            if spec.ecosystem == "python" and (cov := self._read(helper, "coverage.json")):
                coverage = reports.python_changed_line_coverage(cov, spec.changed_lines)
            elif spec.ecosystem == "node" and (cov := self._read(helper, "coverage-final.json")):
                coverage = reports.istanbul_changed_line_coverage(cov, spec.changed_lines)
        except Exception:
            coverage = None
        return SandboxRun(
            snapshot=spec.snapshot,
            install_ok=install_ok,
            exit_code=run.exit_code,
            timed_out=run.timed_out,
            cases=cases,
            changed_line_coverage=coverage,
            log_tail=logs[-6000:],
            duration_s=run.duration_s,
            error=("killed (memory limit)" if run.exit_code == 137 and not run.timed_out else None)
            or self._workspace_full(helper),
        )

    def _cleanup(self, helper: Any, volume: Any) -> None:
        if helper is not None:
            with contextlib.suppress(Exception):
                helper.remove(force=True)
        if volume is not None:
            with contextlib.suppress(Exception):
                volume.remove(force=True)
