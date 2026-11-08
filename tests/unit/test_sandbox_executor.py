"""DockerExecutor behaviour with a fake Docker client (no daemon needed)."""

from __future__ import annotations

import io
import tarfile
from types import SimpleNamespace
from typing import Any

from prreview.github.fake import make_tarball
from prreview.sandbox.protocol import JobRequest, TestRunSpec
from prreview.sandbox.runner.config import RunnerSettings
from prreview.sandbox.runner.executor import DockerExecutor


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
