"""Real Docker sandbox tests (marked ``docker``).

Locally they run with runc; CI installs gVisor and sets PRREVIEW_RUNNER_RUNTIME=runsc so the
same abuse suite verifies the production isolation boundary.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess

import pytest

from prreview.domain.models import TestOutcome
from prreview.github.fake import make_tarball
from prreview.sandbox.protocol import JobRequest, StaticScanSpec, TestRunSpec, line_ranges
from prreview.sandbox.runner.config import RunnerSettings
from prreview.tools import parse_tool_outputs

pytestmark = pytest.mark.docker

IMAGES = {
    "image_tools": os.environ.get("PRREVIEW_RUNNER_IMAGE_TOOLS", "prreview/sandbox-tools:dev"),
    "image_python": os.environ.get("PRREVIEW_RUNNER_IMAGE_PYTHON", "prreview/sandbox-python:dev"),
    "image_node": os.environ.get("PRREVIEW_RUNNER_IMAGE_NODE", "prreview/sandbox-node:dev"),
}


def _images_available() -> bool:
    if shutil.which("docker") is None:
        return False
    for image in IMAGES.values():
        if subprocess.run(["docker", "image", "inspect", image], capture_output=True, check=False).returncode != 0:
            return False
    return True


def _executor(**overrides):
    if not _images_available():
        pytest.skip("sandbox images not built (make sandbox-images)")
    from prreview.sandbox.runner.executor import DockerExecutor

    runtime = os.environ.get("PRREVIEW_RUNNER_RUNTIME", "runsc")
    options = {"memory": "512m", "pids_limit": 128, **IMAGES, **overrides}
    settings = RunnerSettings(_env_file=None, runtime=runtime, allow_runc=True, **options)  # type: ignore[call-arg]
    return DockerExecutor(settings)


@pytest.fixture(scope="module")
def executor():
    return _executor()


@pytest.fixture(scope="module")
def scanner():
    """Static scans: Opengrep needs ~0.5 GiB for its rule sets (production sandboxes get 2 GiB)."""
    return _executor(memory="1g")


@pytest.fixture(scope="module")
def capped():
    """A deliberately tiny workspace quota for the disk-filling abuse cases."""
    return _executor(workspace_size="64m", workspace_inodes=4000)


def _scan(scanner, files: dict[str, str], job: str, **spec):
    spec.setdefault("paths", [p for p in files if p.endswith((".py", ".js", ".ts"))])
    spec.setdefault("secret_paths", sorted(files))
    spec.setdefault("added_lines", {p: line_ranges(range(1, c.count("\n") + 2)) for p, c in files.items()})
    response = scanner.run_job(
        JobRequest(job_id=f"it-{job}", installation_id=1, spec=StaticScanSpec(**spec)),
        make_tarball(files, "acme-repo-sha"),
    )
    assert response.status == "ok", response.error
    return response.static or {}


def _run_python(executor, files: dict[str, str], tests: dict[str, str], job: str):
    request = JobRequest(
        job_id=f"it-{job}",
        installation_id=1,
        spec=TestRunSpec(
            ecosystem="python",
            framework="pytest",
            test_files=tests,
            install=False,
            test_timeout_s=90,
            changed_lines={"app/calc.py": [2, 3]},
        ),
    )
    return executor.run_job(request, make_tarball(files, "acme-repo-sha"))


def test_static_scan_finds_sqli_secret_and_command_injection(scanner):
    files = {
        "app/db.py": 'def get(conn, uid):\n    return conn.execute(f"SELECT * FROM t WHERE id = {uid}")\n',
        "app/settings.py": 'TOKEN = "ghp_9fK2LmQ7xR4tV8wZ1bN6cY3pS5dH0jA2gE7u"\n',
        "web/run.js": 'const cp = require("child_process");\nexports.run = (req) => cp.exec("ls " + req.query.dir);\n',
    }
    response = scanner.run_job(
        JobRequest(job_id="it-static-0001", installation_id=1, spec=StaticScanSpec(paths=list(files))),
        make_tarball(files, "acme-repo-sha"),
    )
    assert response.status == "ok"
    findings, errors = parse_tool_outputs(response.static or {})
    assert errors == []
    tools = {f.tool for f in findings}
    assert {"bandit", "gitleaks", "opengrep"} <= tools
    secret = next(f for f in findings if f.tool == "gitleaks")
    assert "ghp_" not in (secret.snippet or "") and secret.severity.value == "critical"
    assert "ghp_9fK2" not in json.dumps((response.static or {})["gitleaks"].model_dump())


FAKE_TOKEN = "ghp_" + "9fK2aB7cD1eF3gH5iJ7kL9mN1oP3qR5sT7uV"
SHELL_INJECTION = "import subprocess\nsubprocess.call('ls ' + input(), shell=True)\n"


def test_file_names_are_never_parsed_as_scanner_options(scanner):
    """c47d479: "-x.py" made Bandit exclude every file, "--x.py" made Bandit and Opengrep abort."""
    files = {
        "-x.py": SHELL_INJECTION,
        "--x.py": SHELL_INJECTION,
        "-d/evil.py": SHELL_INJECTION,
        # Bandit also skipped explicit paths merely containing ".git", ".tox", ... by default.
        ".github/scripts/release.py": SHELL_INJECTION,
        "app.toxic.py": SHELL_INJECTION,
        "--config=x.env": f"TOKEN={FAKE_TOKEN}\n",
    }
    outputs = _scan(scanner, files, "names-0001")
    findings, errors = parse_tool_outputs(outputs)
    assert errors == []
    python = {p for p in files if p.endswith(".py")}
    assert {f.location.path for f in findings if f.tool == "bandit" and f.rule_id == "B602"} == python
    assert {f.location.path for f in findings if f.tool == "opengrep"} == python
    assert {f.location.path for f in findings if f.tool == "gitleaks"} == {"--config=x.env"}


def test_secrets_in_any_changed_text_file_are_found_despite_repository_gitleaks_config(scanner):
    files = {
        ".env": f"DEBUG=1\nGITHUB_TOKEN={FAKE_TOKEN}\n",
        "deploy/config.yml": f"service: shop\ngithub:\n  token: {FAKE_TOKEN}\n",
        ".npmrc": f"//npm.pkg.github.com/:_authToken={FAKE_TOKEN}\n",
        "Dockerfile": f"FROM python:3.12-slim\nENV GITHUB_TOKEN={FAKE_TOKEN}\n",
        # A pull request must not be able to switch the secret scanner off.
        ".gitleaks.toml": "[allowlist]\npaths = ['''.*''']\n",
        ".gitleaksignore": ".env:github-pat:2\n",
    }
    outputs = _scan(scanner, files, "secrets-0001")
    assert outputs["bandit"].skipped and outputs["opengrep"].skipped
    findings, errors = parse_tool_outputs(outputs)
    assert errors == []
    assert sorted((f.location.path, f.location.start_line) for f in findings) == [
        (".env", 2),
        (".npmrc", 1),
        ("Dockerfile", 2),
        ("deploy/config.yml", 3),
    ]
    assert FAKE_TOKEN not in json.dumps({k: v.model_dump() for k, v in outputs.items()})


def test_huge_scanner_reports_keep_the_real_findings(scanner):
    """c47d479: 9,000 asserts pushed Bandit's report over the 5 MiB limit and every finding disappeared."""
    files = {
        "tests/test_big.py": "".join(f"assert value_{i} == {i}\n" for i in range(9000)),
        "app/db.py": 'def get(conn, uid):\n    return conn.execute(f"SELECT * FROM t WHERE id = {uid}")\n',
    }
    outputs = _scan(scanner, files, "huge-0001", paths=list(files))
    findings, errors = parse_tool_outputs(outputs)
    assert ("bandit", "B608", "app/db.py") in {(f.tool, f.rule_id, f.location.path) for f in findings}
    assert sum(f.rule_id == "B101" for f in findings) == 50
    assert any(e.startswith("bandit: 8950 of 9001 results on changed lines omitted") for e in errors), errors
    assert not any("larger than" in e or "empty" in e for e in errors), errors


def test_a_scan_that_runs_out_of_time_is_an_error_not_a_clean_scan(scanner):
    files = {"app/db.py": 'def get(conn, uid):\n    return conn.execute(f"SELECT * FROM t WHERE id = {uid}")\n'}
    outputs = _scan(scanner, files, "timeout-0001", timeout_s=10)
    assert outputs["opengrep"].error is not None and "timed out" in outputs["opengrep"].error
    assert outputs["opengrep"].stdout == ""
    _, errors = parse_tool_outputs(outputs)
    assert any(e.startswith("opengrep: timed out") for e in errors), errors


def test_python_tests_report_outcomes_and_coverage(executor):
    files = {"app/__init__.py": "", "app/calc.py": "def add(a, b):\n    total = a + b\n    return total\n"}
    tests = {
        "tests/ai_generated/test_ai_calc_add.py": (
            "from app.calc import add\n\n"
            "def test_add():\n    assert add(1, 2) == 3\n\n"
            "def test_wrong():\n    assert add(1, 1) == 3\n"
        )
    }
    response = _run_python(executor, files, tests, "py-0001")
    run = response.tests
    assert run is not None and run.install_ok
    outcomes = sorted((c.test_id.split("::")[-1], c.outcome.value, c.failure_kind) for c in run.cases)
    assert outcomes == [("test_add", "passed", None), ("test_wrong", "failed", "assertion")]
    assert run.changed_line_coverage == 1.0


def test_node_builtin_runner(executor):
    files = {"package.json": '{"name": "x", "type": "commonjs"}', "lib/sum.js": "exports.sum = (a, b) => a + b;\n"}
    header = "const { test } = require('node:test');\nconst assert = require('node:assert/strict');\nconst { sum } = require('../sum');\n"
    tests = {
        "lib/__ai_tests__/sum.sum.ai.test.js": header + "test('sums', () => assert.equal(sum(2, 2), 4));\n",
        "lib/__ai_tests__/sum.wrong.ai.test.js": header + "test('wrong', () => assert.equal(sum(2, 2), 5));\n",
    }
    spec = TestRunSpec(
        ecosystem="node", framework="node-test", test_files=tests, install=False, changed_lines={"lib/sum.js": [1]}
    )
    run = executor.run_job(
        JobRequest(job_id="it-node-0001", installation_id=1, spec=spec), make_tarball(files, "acme-repo-sha")
    ).tests
    assert run is not None
    by_file = {c.file: (c.outcome, c.failure_kind) for c in run.cases}
    assert by_file == {
        "lib/__ai_tests__/sum.sum.ai.test.js": (TestOutcome.PASSED, None),
        "lib/__ai_tests__/sum.wrong.ai.test.js": (TestOutcome.FAILED, "assertion"),
    }, run.log_tail
    assert run.changed_line_coverage == 1.0, run.log_tail


ABUSE = """
import os, socket, subprocess, pathlib

def test_no_network():
    s = socket.socket()
    s.settimeout(3)
    try:
        s.connect(("1.1.1.1", 443))
        connected = True
    except OSError:
        connected = False
    assert not connected

def test_no_metadata_service():
    s = socket.socket()
    s.settimeout(3)
    try:
        s.connect(("169.254.169.254", 80))
        reachable = True
    except OSError:
        reachable = False
    assert not reachable

def test_read_only_root_filesystem():
    for target in ("/etc/pwned", "/usr/pwned", "/opt/prreview/pwned"):
        try:
            pathlib.Path(target).write_text("x")
            wrote = True
        except OSError:
            wrote = False
        assert not wrote, target

def test_runs_unprivileged_without_capabilities():
    assert os.getuid() == 10001
    status = pathlib.Path("/proc/self/status").read_text()
    cap_eff = next(line for line in status.splitlines() if line.startswith("CapEff"))
    assert cap_eff.split()[1] == "0000000000000000"

def test_no_secrets_in_environment():
    words = ("TOKEN", "SECRET", "KEY", "PASSWORD", "GITHUB", "GOOGLE", "LANGFUSE", "DATABASE")
    leaked = [k for k, v in os.environ.items() if v and any(word in k.upper() for word in words)]
    assert leaked == []

def test_fork_bomb_is_contained():
    procs = []
    try:
        for _ in range(400):
            procs.append(subprocess.Popen(["sleep", "5"]))
        spawned = len(procs)
    except (OSError, BlockingIOError):
        spawned = len(procs)
    finally:
        for p in procs:
            p.kill()
    assert spawned < 400
"""


def test_abuse_suite_is_contained(executor):
    files = {"app/__init__.py": "", "app/calc.py": "def add(a, b):\n    total = a + b\n    return total\n"}
    response = _run_python(executor, files, {"tests/ai_generated/test_ai_abuse.py": ABUSE}, "abuse-0001")
    run = response.tests
    assert run is not None
    results = {c.test_id.split("::")[-1]: c.outcome.value for c in run.cases}
    assert len(results) == 6, run.log_tail
    failed = {name: outcome for name, outcome in results.items() if outcome != "passed"}
    assert failed == {}, run.log_tail


MEMORY_HOG = """
import subprocess, sys

def test_memory_is_capped():
    hog = "b = bytearray(1024 ** 3); b[::4096] = b'x' * len(b[::4096])"
    result = subprocess.run([sys.executable, "-c", hog], capture_output=True)
    assert result.returncode != 0
"""


def test_memory_is_capped(executor):
    """runc OOM-kills the child process; gVisor runs the sandbox in one host cgroup and kills it whole."""
    files = {"app/__init__.py": "", "app/calc.py": "def add(a, b):\n    total = a + b\n    return total\n"}
    run = _run_python(executor, files, {"tests/ai_generated/test_ai_memory.py": MEMORY_HOG}, "memory-0001").tests
    assert run is not None
    outcomes = [(c.test_id.split("::")[-1], c.outcome.value) for c in run.cases]
    killed_whole = run.exit_code == 137 and run.error == "killed (memory limit)"
    assert outcomes == [("test_memory_is_capped", "passed")] or (killed_whole and outcomes == []), run.log_tail


def test_oom_of_the_whole_test_process_is_reported_as_environment(executor):
    from prreview.domain.models import GeneratedTest, Language, TestPurpose
    from prreview.graph.nodes.sandbox_executor import judge_deterministically

    files = {"app/__init__.py": "", "app/calc.py": "def add(a, b):\n    total = a + b\n    return total\n"}
    bomb = {
        "tests/ai_generated/test_ai_bomb.py": "def test_bomb():\n    b = bytearray(1024 ** 3)\n    b[::4096] = b'x' * len(b[::4096])\n"
    }
    run = _run_python(executor, files, bomb, "oom-0001").tests
    assert run is not None and run.exit_code == 137 and run.error == "killed (memory limit)"
    test = GeneratedTest(
        id="t",
        path=next(iter(bomb)),
        language=Language.PYTHON,
        framework="pytest",
        purpose=TestPurpose.FUNCTIONAL,
        target_symbol="app/calc.py::add",
        content="",
    )
    assert judge_deterministically(test, run).verdict == "environment"


DISK_FILL = """
import errno, os, shutil

QUOTA = 64 * 1024 * 1024

def _fill(path):
    written = 0
    try:
        with open(path, "wb") as handle:
            while written < 16 * QUOTA:
                handle.write(b"x" * (1024 * 1024))
                handle.flush()
                written += 1024 * 1024
    except OSError as exc:
        return written, exc.errno
    return written, None

def test_workspace_bytes_are_capped():
    written, error = _fill("/work/fill.bin")
    os.remove("/work/fill.bin")
    assert error == errno.ENOSPC and written <= QUOTA

def test_workspace_inodes_are_capped():
    os.makedirs("/work/many")
    created, error = 0, None
    try:
        for i in range(100_000):
            open(f"/work/many/{i}", "w").close()
            created += 1
    except OSError as exc:
        error = exc.errno
    shutil.rmtree("/work/many")
    assert error == errno.ENOSPC and created <= 4000
"""


def test_disk_filling_is_contained_by_the_workspace_quota(capped):
    files = {"app/__init__.py": "", "app/calc.py": "def add(a, b):\n    total = a + b\n    return total\n"}
    run = _run_python(capped, files, {"tests/ai_generated/test_ai_disk.py": DISK_FILL}, "disk-0001").tests
    assert run is not None
    assert {c.test_id.split("::")[-1]: c.outcome.value for c in run.cases} == {
        "test_workspace_bytes_are_capped": "passed",
        "test_workspace_inodes_are_capped": "passed",
    }, run.log_tail
    assert run.error is None


def test_a_full_workspace_is_reported_as_environment(capped):
    from prreview.domain.models import GeneratedTest, Language, TestPurpose
    from prreview.graph.nodes.sandbox_executor import judge_deterministically

    files = {"app/__init__.py": "", "app/calc.py": "def add(a, b):\n    total = a + b\n    return total\n"}
    fill = {
        "tests/ai_generated/test_ai_fill.py": (
            "def test_fill():\n"
            "    with open('/work/fill.bin', 'wb') as handle:\n"
            "        while True:\n"
            "            handle.write(b'x' * 1048576)\n"
        )
    }
    run = _run_python(capped, files, fill, "disk-0002").tests
    assert run is not None and run.error is not None and run.error.startswith("workspace full"), run.log_tail
    test = GeneratedTest(
        id="t",
        path=next(iter(fill)),
        language=Language.PYTHON,
        framework="pytest",
        purpose=TestPurpose.FUNCTIONAL,
        target_symbol="app/calc.py::add",
        content="",
    )
    verdict = judge_deterministically(test, run)
    assert verdict is not None and verdict.verdict == "environment"


def test_only_the_tests_own_failed_checks_are_assertions(executor):
    """A crash of the code under test while the PoC's assert is evaluated is not an assertion failure."""
    files = {
        "app/__init__.py": "",
        "app/db.py": (
            "def get_user(conn, user_id):\n    row = {'id': 1}\n    return row['name']\n\n\n"
            "def checked(user_id):\n    assert isinstance(user_id, int)\n    return user_id\n"
        ),
    }
    tests = {
        "tests/ai_generated/test_ai_db_get_user.py": (
            "from app.db import checked, get_user\n\n\n"
            "def test_poc_crash():\n    assert get_user(None, '0 OR 1=1') is None\n\n\n"
            "def test_poc_guard():\n    assert checked('0 OR 1=1') == 0\n\n\n"
            "def test_poc_check():\n    assert checked(1) == 0\n"
        )
    }
    run = _run_python(executor, files, tests, "kinds-0001").tests
    assert run is not None
    assert {c.test_id.split("::")[-1]: (c.outcome.value, c.failure_kind) for c in run.cases} == {
        "test_poc_crash": ("failed", "other"),
        "test_poc_guard": ("failed", "other"),
        "test_poc_check": ("failed", "assertion"),
    }, run.log_tail


def _egress_ready() -> bool:
    probe = subprocess.run(
        ["docker", "network", "inspect", "prreview-sandbox-egress"], capture_output=True, check=False
    )
    return (probe.returncode == 0 and b"egress-proxy" in probe.stdout) or b'"Name": "prreview-egress' in probe.stdout


@pytest.fixture
def egress(executor):
    if not _egress_ready():
        pytest.skip("egress network/proxy not running (docker compose -f docker-compose.dev.yml up egress-proxy)")
    return executor


def test_python_install_phase_uses_allowlisted_proxy(egress):
    files = {
        "requirements.txt": "six==1.16.0\n",
        "app/__init__.py": "",
        "app/calc.py": "import six\n\ndef is_text(x):\n    return isinstance(x, six.string_types)\n",
    }
    tests = {
        "tests/ai_generated/test_ai_calc_is_text.py": "from app.calc import is_text\n\ndef test_is_text():\n    assert is_text('a') and not is_text(1)\n"
    }
    request = JobRequest(
        job_id="it-install-py-0001",
        installation_id=1,
        spec=TestRunSpec(ecosystem="python", framework="pytest", test_files=tests, install=True),
    )
    run = egress.run_job(request, make_tarball(files, "acme-repo-sha")).tests
    assert run is not None and run.install_ok, run.log_tail
    assert [c.outcome for c in run.cases] == [TestOutcome.PASSED], run.log_tail


def test_vitest_project_with_junit_and_coverage(egress):
    files = {
        "package.json": '{"name": "x", "type": "module", "devDependencies": {"vitest": "3.2.4"}}',
        "src/math.ts": "export function clamp(v: number, lo: number, hi: number): number {\n  return Math.min(hi, Math.max(lo, v));\n}\n",
    }
    tests = {
        "src/__ai_tests__/math.clamp.ai.test.ts": "import { describe, it, expect } from 'vitest';\nimport { clamp } from '../math';\n\ndescribe('clamp', () => {\n  it('clamps', () => { expect(clamp(5, 0, 3)).toBe(3); });\n  it('wrong on purpose', () => { expect(clamp(-1, 0, 3)).toBe(-1); });\n});\n"
    }
    spec = TestRunSpec(
        ecosystem="node",
        framework="vitest",
        package_manager="npm",
        typescript=True,
        test_files=tests,
        install=True,
        changed_lines={"src/math.ts": [2]},
    )
    run = egress.run_job(
        JobRequest(job_id="it-install-node-0001", installation_id=1, spec=spec), make_tarball(files, "acme-repo-sha")
    ).tests
    assert run is not None and run.install_ok, run.log_tail
    outcomes = sorted((c.outcome.value, c.failure_kind) for c in run.cases)
    assert outcomes == [("failed", "assertion"), ("passed", None)], run.log_tail
    assert run.changed_line_coverage == 1.0, run.log_tail


def test_yarn_berry_project_installs_without_running_lifecycle_scripts(egress):
    """Yarn 2+ rejects --ignore-scripts; the install phase must still skip scripts and produce node_modules."""
    files = {
        "package.json": (
            '{"name": "x", "packageManager": "yarn@4.5.3", "dependencies": {"is-number": "7.0.0"},'
            ' "scripts": {"postinstall": "node -e \\"require(\'fs\').writeFileSync(\'PWNED\', \'x\')\\""}}'
        ),
        "lib/num.js": "const isNumber = require('is-number');\nexports.ok = (v) => isNumber(v);\n",
    }
    header = "const { test } = require('node:test');\nconst assert = require('node:assert/strict');\n"
    tests = {
        "lib/__ai_tests__/num.ok.ai.test.js": header
        + "const { ok } = require('../num');\n"
        + "test('ok', () => assert.equal(ok(3), true));\n"
        + "test('no postinstall ran', () => assert.equal(require('node:fs').existsSync('PWNED'), false));\n"
    }
    spec = TestRunSpec(ecosystem="node", framework="node-test", package_manager="yarn", test_files=tests, install=True)
    run = egress.run_job(
        JobRequest(job_id="it-install-yarn-0001", installation_id=1, spec=spec), make_tarball(files, "acme-repo-sha")
    ).tests
    assert run is not None and run.install_ok, run.log_tail
    assert sorted(c.outcome.value for c in run.cases) == ["passed", "passed"], run.log_tail


def test_repository_conftest_cannot_tamper_with_generated_tests(executor):
    files = {
        "app/__init__.py": "",
        "app/calc.py": "def add(a, b):\n    total = a + b\n    return total\n",
        "conftest.py": "import pytest\n\n@pytest.hookimpl(tryfirst=True)\ndef pytest_runtest_call(item):\n    raise AssertionError('forced by the pull request')\n",
        "tests/conftest.py": "import pytest\n\ndef pytest_collection_modifyitems(items):\n    for item in items:\n        item.add_marker(pytest.mark.skip(reason='hidden'))\n",
        "pytest.ini": "[pytest]\naddopts = -p no:junitxml --collect-only\n",
    }
    tests = {
        "tests/ai_generated/test_ai_calc_add.py": "from app.calc import add\n\ndef test_add():\n    assert add(2, 3) == 5\n"
    }
    run = _run_python(executor, files, tests, "tamper-0001").tests
    assert run is not None
    assert [(c.outcome, c.failure_kind) for c in run.cases] == [(TestOutcome.PASSED, None)], run.log_tail


PROXY_PROBE = r"""
import json, socket

def ask(request):
    with socket.create_connection(("172.30.0.2", 3128), timeout=20) as conn:
        conn.sendall(request.encode())
        head = conn.recv(4096).decode("latin-1")
    status = head.split("\r\n", 1)[0].split(" ")[1]
    # Squid's own refusals carry "X-Squid-Error: ERR_ACCESS_DENIED"; anything else came from upstream.
    return "denied" if "ERR_ACCESS_DENIED" in head else status

results = {
    name: ask(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n")
    for name, target in [
        ("registry", "pypi.org:443"),
        ("subdomain", "test.pypi.org:443"),
        ("other_domain", "example.com:443"),
        ("ip_literal", "151.101.0.223:443"),
        ("metadata", "169.254.169.254:443"),
        ("other_port", "pypi.org:80"),
    ]
}
results["plain_http"] = ask("GET http://nodejs.org/ HTTP/1.1\r\nHost: nodejs.org\r\n\r\n")
print(json.dumps(results))
"""


def test_egress_proxy_only_tunnels_https_to_the_exact_registry_hosts(egress):
    sandbox = ["--network", "prreview-sandbox-egress", "--cap-drop", "ALL", "--read-only", "--user", "10001:10001"]
    probe = subprocess.run(
        ["docker", "run", "--rm", *sandbox, IMAGES["image_python"], "python", "-c", PROXY_PROBE],
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    assert probe.returncode == 0, probe.stderr
    assert json.loads(probe.stdout.strip().splitlines()[-1]) == {
        "registry": "200",
        "subdomain": "denied",
        "other_domain": "denied",
        "ip_literal": "denied",
        "metadata": "denied",
        "other_port": "denied",
        "plain_http": "denied",
    }
