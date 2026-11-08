"""DockerExecutor behaviour with a fake Docker client (no daemon needed)."""

from __future__ import annotations

import io
import json
import tarfile
from types import SimpleNamespace
from typing import Any

import pytest

from prreview.github.fake import make_tarball
from prreview.sandbox.protocol import JobRequest, StaticScanSpec, TestRunSpec, ToolOutput, line_ranges
from prreview.sandbox.runner.config import RunnerSettings
from prreview.sandbox.runner.executor import DockerExecutor
from prreview.tools import parse_tool_outputs

BANDIT_REPORT = json.dumps(
    {
        "results": [
            {
                "filename": "app/db.py",
                "test_id": "B608",
                "test_name": "hardcoded_sql_expressions",
                "issue_severity": "MEDIUM",
                "issue_confidence": "HIGH",
                "issue_cwe": {"id": 89},
                "issue_text": "SQL",
                "line_number": 2,
                "line_range": [2],
            }
        ]
    }
).encode()


class NotFoundError(Exception):
    status_code = 404


def _tar(name: str, data: bytes, *, symlink: bool = False) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        info = tarfile.TarInfo(name)
        if symlink:
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/shadow"
            tar.addfile(info)
        else:
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class FakeHelper:
    """The long-running helper: serves /work/out files and records what is copied in."""

    def __init__(self, out: dict[str, Any], stat_fs: str = "4096 393216 300000 250000 249000") -> None:
        self.out = out
        self.stat_fs = stat_fs
        self.put: list[tuple[str, bytes]] = []
        self.removed = False

    def get_archive(self, path: str) -> tuple[Any, dict[str, Any]]:
        name = path.rsplit("/", 1)[-1]
        if name not in self.out:
            raise NotFoundError(path)
        value = self.out[name]
        if value == "symlink":
            return iter([_tar(name, b"", symlink=True)]), {"name": name, "size": 11}
        data = _tar(name, value)
        return iter([data[i : i + 4096] for i in range(0, len(data), 4096)]), {"name": name, "size": len(value)}

    def put_archive(self, path: str, data: bytes) -> bool:
        self.put.append((path, data))
        return True

    def exec_run(self, cmd: list[str], **_: Any) -> SimpleNamespace:
        return SimpleNamespace(exit_code=0, output=self.stat_fs.encode())

    def remove(self, force: bool = False) -> None:
        self.removed = True


class FakeJobContainer:
    def __init__(self, exit_code: int | None) -> None:
        self.exit_code = exit_code

    def wait(self, timeout: int) -> dict[str, int]:
        if self.exit_code is None:
            raise TimeoutError("read timed out")
        return {"StatusCode": self.exit_code}

    def kill(self) -> None: ...

    def logs(self, **_: Any) -> bytes:
        return b"log"

    def remove(self, force: bool = False) -> None: ...


class FakeVolume:
    def __init__(self, name: str) -> None:
        self.name = name
        self.removed = False

    def remove(self, force: bool = False) -> None:
        self.removed = True


class FakeDocker:
    def __init__(self, helper: FakeHelper, job_exit_codes: list[int | None] | None = None) -> None:
        self.helper = helper
        self.job_exit_codes = list(job_exit_codes or [0])
        self.runs: list[dict[str, Any]] = []
        self.volume_kwargs: dict[str, Any] = {}
        self.volume: FakeVolume | None = None
        self.containers = SimpleNamespace(run=self._run, list=lambda **_: [])
        self.volumes = SimpleNamespace(create=self._create_volume, list=lambda **_: [])

    def info(self) -> dict[str, Any]:
        return {"Runtimes": {"runc": {}, "runsc": {}}}

    def _create_volume(self, **kwargs: Any) -> FakeVolume:
        self.volume_kwargs = kwargs
        self.volume = FakeVolume(kwargs["name"])
        return self.volume

    def _run(self, image: str, command: list[str], **kwargs: Any) -> Any:
        self.runs.append({"image": image, "command": command, **kwargs})
        if command[0] == "sleep":
            return self.helper
        return FakeJobContainer(self.job_exit_codes.pop(0) if self.job_exit_codes else 0)


def _executor(docker: FakeDocker, **overrides: Any) -> DockerExecutor:
    settings = RunnerSettings(_env_file=None, image_tools="tools:test", **overrides)  # type: ignore[call-arg]
    return DockerExecutor(settings, client=docker)


def _status(state: str = "ok", **fields: Any) -> bytes:
    return json.dumps({"state": state, "exit_code": fields.pop("exit_code", 1), **fields}).encode()


def _scan(out: dict[str, Any], *, exit_codes: list[int | None] | None = None, **overrides: Any):
    docker = FakeDocker(FakeHelper(out), exit_codes)
    spec = StaticScanSpec(
        paths=["app/db.py", "-x.py"],
        secret_paths=[".env", "app/db.py"],
        added_lines={"app/db.py": line_ranges([1, 2, 3, 7])},
    )
    response = _executor(docker, **overrides).run_job(
        JobRequest(job_id="scan-0000000000001", installation_id=1, spec=spec),
        make_tarball({"app/db.py": "x = 1\n", "-x.py": "y = 2\n", ".env": "A=1\n"}),
    )
    return response, docker


def _run_tests(docker: FakeDocker, **overrides: Any):
    spec = TestRunSpec(
        ecosystem="python", framework="pytest", test_files={"tests/test_x.py": "def test(): pass\n"}, install=False
    )
    request = JobRequest(job_id="test-0000000000001", installation_id=1, spec=spec)
    return _executor(docker, **overrides).run_job(request, make_tarball({"a.py": ""})).tests


def test_each_job_gets_a_capped_tmpfs_workspace_kept_mounted_by_a_running_helper():
    docker = FakeDocker(FakeHelper({}))
    run = _run_tests(docker, workspace_size="768m", workspace_inodes=5000)
    assert run is not None and run.error is None
    options = docker.volume_kwargs["driver_opts"]
    assert options["type"] == "tmpfs" and options["device"] == "tmpfs"
    assert {"size=768m", "nr_inodes=5000", "uid=10001", "gid=10001", "nosuid", "nodev"} <= set(options["o"].split(","))
    helper_run, test_run = docker.runs
    # Docker discards a tmpfs volume when no running container uses it: the helper runs for the whole job.
    assert helper_run["command"][0] == "sleep" and int(helper_run["command"][1]) > 240
    assert helper_run["network_mode"] == "none" and helper_run["read_only"] and helper_run["cap_drop"] == ["ALL"]
    volume = {docker.volume_kwargs["name"]: {"bind": "/work", "mode": "rw"}}
    assert helper_run["volumes"] == test_run["volumes"] == volume
    assert docker.helper.put and docker.helper.put[0][0] == "/work"
    assert docker.helper.removed and docker.volume is not None and docker.volume.removed


def test_a_full_workspace_is_named_as_the_cause_of_a_failed_run():
    helper = FakeHelper({}, stat_fs="4096 393216 12 250000 249000")
    docker = FakeDocker(helper, job_exit_codes=[1, 1])
    spec = TestRunSpec(ecosystem="python", framework="pytest", test_files={"tests/test_x.py": "def test(): pass\n"})
    run = (
        _executor(docker)
        .run_job(JobRequest(job_id="test-0000000000001", installation_id=1, spec=spec), make_tarball({"a.py": ""}))
        .tests
    )
    assert run is not None and not run.install_ok
    assert run.error == "workspace full: the job used its whole 1536m disk quota"
    assert _run_tests(FakeDocker(FakeHelper({}, stat_fs="4096 393216 300000 250000 100"))).error is not None
    executor = _executor(FakeDocker(FakeHelper({})))
    assert executor._workspace_full(FakeHelper({})) is None
    assert executor._workspace_full(FakeHelper({}, stat_fs="garbage")) is None


def test_static_scan_request_travels_as_a_file_in_the_workspace():
    response, docker = _scan({"bandit.status": _status(), "bandit.json": BANDIT_REPORT})
    assert response.status == "ok"
    scan_run = docker.runs[1]
    assert scan_run["command"] == ["python3", "-I", "/opt/prreview/static_scan.py"]
    assert scan_run["network_mode"] == "none" and scan_run["runtime"] == "runsc"
    # Paths are never passed through the environment (newlines, size limits).
    assert scan_run["environment"].keys() == {"HOME", "XDG_CACHE_HOME", "CI", "TZ", "LANG"}
    (_, inputs) = docker.helper.put[1]
    with tarfile.open(fileobj=io.BytesIO(inputs)) as tar:
        member = tar.getmember("in/static_scan.json")
        request = json.loads(tar.extractfile(member).read())  # type: ignore[union-attr]
    assert member.uid == 10001
    assert request["sast_paths"] == ["app/db.py", "-x.py"] and request["secret_paths"] == [".env", "app/db.py"]
    assert request["added_lines"] == {"app/db.py": [[1, 3], [7, 7]]}
    assert request["tools"] == ["bandit", "opengrep", "gitleaks"] and request["jobs"] == 2


def test_scanner_failures_are_errors_never_clean_scans():
    out = {
        # bandit: completed
        "bandit.status": _status(warnings=["1 file(s) could not be analysed: bad.py (syntax error)"]),
        "bandit.json": BANDIT_REPORT,
        "bandit.stderr": b"",
        # opengrep: killed by the job timeout before writing its status (the old script left an empty report)
        "opengrep.json": b"",
        # gitleaks: status says ok but the report is larger than the limit
        "gitleaks.status": _status(exit_code=0),
        "gitleaks.json": b"[" + b" " * 2048 + b"]",
    }
    response, _ = _scan(out, exit_codes=[None], max_report_bytes=1024)
    outputs = response.static or {}
    assert outputs["bandit"].exit_code == 1 and outputs["bandit"].error is None
    assert outputs["opengrep"].error == "timed out" and outputs["opengrep"].stdout == ""
    assert outputs["gitleaks"].error is not None and "larger than the 1024-byte limit" in outputs["gitleaks"].error
    findings, errors = parse_tool_outputs(outputs)
    assert [f.rule_id for f in findings] == ["B608"]
    assert errors == [
        "bandit: 1 file(s) could not be analysed: bad.py (syntax error)",
        "opengrep: timed out",
        "gitleaks: report larger than the 1024-byte limit",
    ]


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        ({"bandit.status": _status("failed", exit_code=2, error="exited with status 2")}, "exited with status 2"),
        ({"bandit.status": b"{not json"}, "unreadable scanner status"),
        ({"bandit.status": _status()}, "report missing"),
        ({"bandit.status": _status(), "bandit.json": b"  \n"}, "report empty"),
        ({"bandit.status": _status(), "bandit.json": "symlink"}, "report not a regular file"),
        ({}, "did not finish (scanner exit status 0)"),
    ],
)
def test_incomplete_scanner_results_are_reported_as_errors(files, expected):
    response, _ = _scan(files)
    bandit = (response.static or {})["bandit"]
    assert bandit.error is not None and bandit.error.startswith(expected) and bandit.stdout == ""


def test_tools_with_nothing_to_scan_are_skipped_not_failed():
    response, _ = _scan({"bandit.status": _status("skipped", exit_code=None, reason="no Python files to scan")})
    bandit = (response.static or {})["bandit"]
    assert bandit == ToolOutput(skipped="no Python files to scan", stderr_tail="", duration_s=0.0)
    assert parse_tool_outputs({"bandit": bandit}) == ([], [])


# --------------------------------------------------------------------------- runtime, rejection and cleanup paths
def test_a_missing_gvisor_runtime_is_refused_unless_runc_is_explicitly_allowed():
    docker = FakeDocker(FakeHelper({}))
    docker.info = lambda: {"Runtimes": {"runc": {}}}  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="'runsc' is not available"):
        _executor(docker)
    assert _executor(docker, allow_runc=True).runtime == "runc"


def test_archives_that_cannot_be_repacked_are_rejected_before_any_container_starts():
    docker = FakeDocker(FakeHelper({}))
    spec = StaticScanSpec(paths=["a.py"])
    response = _executor(docker).run_job(
        JobRequest(job_id="scan-0000000000002", installation_id=1, spec=spec), b"no tar"
    )
    assert response.status == "rejected" and response.error and docker.runs == []


def test_an_unexpected_docker_error_fails_the_job_and_still_cleans_up():
    helper = FakeHelper({})

    def broken_put(path: str, data: bytes) -> bool:
        raise OSError("disk I/O error")

    helper.put_archive = broken_put  # type: ignore[method-assign]
    docker = FakeDocker(helper)
    spec = StaticScanSpec(paths=["a.py"])
    request = JobRequest(job_id="scan-0000000000003", installation_id=1, spec=spec)
    response = _executor(docker).run_job(request, make_tarball({"a.py": ""}))
    assert (response.status, response.error) == ("error", "OSError")
    assert helper.removed and docker.volume is not None and docker.volume.removed


def test_janitor_removes_labelled_leftovers_and_ignores_failures():
    class Leftover:
        def __init__(self, fail: bool) -> None:
            self.fail = fail

        def remove(self, force: bool = False) -> None:
            if self.fail:
                raise RuntimeError("already gone")

    docker = FakeDocker(FakeHelper({}))
    docker.containers.list = lambda **_: [Leftover(False), Leftover(True)]
    docker.volumes.list = lambda **_: [Leftover(False)]
    assert _executor(docker).janitor() == 2


# --------------------------------------------------------------------------- report formats
JUNIT_ONE = (
    b'<testsuite><testcase classname="tests.test_x" name="test" file="tests/test_x.py" time="0.01"/></testsuite>'
)


def test_per_file_junit_reports_are_collected_when_there_is_no_combined_report():
    run = _run_tests(FakeDocker(FakeHelper({"junit-0.xml": JUNIT_ONE})))
    assert run is not None and [c.outcome.value for c in run.cases] == ["passed"]


def test_unparseable_reports_are_logged_not_trusted():
    run = _run_tests(FakeDocker(FakeHelper({"jest.json": b"{not json", "coverage.json": b"[]"})))
    assert run is not None and run.cases == [] and "[report parse error" in run.log_tail
    assert run.changed_line_coverage is None


def test_node_coverage_is_read_from_the_istanbul_report():
    docker = FakeDocker(FakeHelper({"coverage-final.json": b"{not json"}))
    spec = TestRunSpec(ecosystem="node", framework="vitest", test_files={"a.test.js": ""}, install=False)
    request = JobRequest(job_id="test-0000000000002", installation_id=1, spec=spec)
    run = _executor(docker, image_node="node:test").run_job(request, make_tarball({"a.js": ""})).tests
    assert run is not None and run.changed_line_coverage is None and docker.runs[-1]["image"] == "node:test"
