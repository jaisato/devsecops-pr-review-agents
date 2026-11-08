from __future__ import annotations

import io
import json
import tarfile
import time

import pytest

from prreview.github.commands import parse_command
from prreview.github.fake import make_tarball
from prreview.github.webhook_security import sign, verify_signature
from prreview.sandbox.protocol import (
    StaticScanSpec,
    TestRunSpec,
    ToolOutput,
    complete_static_outputs,
    job_budget_s,
    line_ranges,
    sign_request,
    verify_request,
)
from prreview.sandbox.runner.app import ReplayCache
from prreview.sandbox.runner.archive import ArchiveError, make_tar, read_regular_file, repack, safe_relpath
from prreview.sandbox.runner.reports import (
    failure_kind,
    istanbul_changed_line_coverage,
    parse_jest,
    parse_junit,
    python_changed_line_coverage,
)

LIMITS = {"max_archive_bytes": 10_000_000, "max_extracted_bytes": 10_000_000, "max_files": 100}


def _malicious_tar() -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:

        def add(name: str, data: bytes = b"x", kind: bytes = tarfile.REGTYPE, link: str = "") -> None:
            info = tarfile.TarInfo(name)
            info.type = kind
            info.linkname = link
            info.size = len(data) if kind == tarfile.REGTYPE else 0
            tar.addfile(info, io.BytesIO(data) if kind == tarfile.REGTYPE else None)

        add("repo-sha/app.py", b"print(1)")
        add("repo-sha/link", kind=tarfile.SYMTYPE, link="/etc/passwd")
        add("repo-sha/hard", kind=tarfile.LNKTYPE, link="repo-sha/app.py")
    return buffer.getvalue()


def test_repack_drops_links_and_reowns_files():
    out = repack(_malicious_tar(), uid=10001, **LIMITS)
    with tarfile.open(fileobj=io.BytesIO(out)) as tar:
        names = {m.name: m for m in tar.getmembers()}
    assert "src/app.py" in names and "src/link" not in names and "src/hard" not in names
    assert names["src/app.py"].uid == 10001 and {"src", "out", ".cache", ".home"} <= set(names)


@pytest.mark.parametrize("path", ["/etc/passwd", "../x", "a/../../x", "", "C:/x", "a\x00b"])
def test_safe_relpath_rejects_traversal(path):
    with pytest.raises(ArchiveError):
        safe_relpath(path)


def test_repack_rejects_traversal_and_overwrites_and_bombs():
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        info = tarfile.TarInfo("repo/../../etc/cron.d/x")
        info.size = 1
        tar.addfile(info, io.BytesIO(b"x"))
    with pytest.raises(ArchiveError):
        repack(buffer.getvalue(), uid=1, **LIMITS)
    archive = make_tarball({"tests/test_a.py": "x"})
    with pytest.raises(ArchiveError):
        repack(archive, uid=1, extra_files={"tests/test_a.py": "evil"}, **LIMITS)
    with pytest.raises(ArchiveError):
        repack(
            make_tarball({f"f{i}.py": "x" for i in range(5)}),
            uid=1,
            max_archive_bytes=10**7,
            max_extracted_bytes=10**7,
            max_files=3,
        )
    with pytest.raises(ArchiveError):
        repack(
            make_tarball({"big.py": "x" * 2000}), uid=1, max_archive_bytes=10**7, max_extracted_bytes=1000, max_files=10
        )


def test_static_scan_protocol_helpers():
    assert line_ranges([7, 1, 2, 3, 3, 9, 8]) == [(1, 3), (7, 9)] and line_ranges([]) == []
    assert job_budget_s(StaticScanSpec(timeout_s=120)) == 120
    spec = TestRunSpec(ecosystem="python", framework="pytest", install_timeout_s=300, test_timeout_s=60)
    assert job_budget_s(spec) == 360 and job_budget_s(spec.model_copy(update={"install": False})) == 60
    scan = StaticScanSpec(tools=["bandit", "gitleaks", "osv"])
    completed = complete_static_outputs(scan, {"bandit": ToolOutput(exit_code=0, stdout='{"results": []}')})
    assert set(completed) == {"bandit", "gitleaks"}
    assert completed["gitleaks"].error == "no result returned by the sandbox runner"
    # Old runners/workers ignore the new optional fields (rolling deploys).
    assert StaticScanSpec.model_validate({"paths": ["a.py"]}).secret_paths is None
    assert ToolOutput.model_validate({"exit_code": 0}).warnings == []


def test_make_tar_writes_inputs_owned_by_the_sandbox_user():
    data = make_tar({"in/static_scan.json": b"{}"}, uid=10001)
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        members = {m.name: m for m in tar.getmembers()}
    assert set(members) == {"in", "in/static_scan.json"}
    assert members["in"].isdir() and members["in/static_scan.json"].uid == 10001
    with pytest.raises(ArchiveError):
        make_tar({"../escape": b"x"}, uid=1)


def test_read_regular_file_ignores_symlinks():
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        info = tarfile.TarInfo("out/junit.xml")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/shadow"
        tar.addfile(info)
    assert read_regular_file(buffer.getvalue(), "junit.xml", 1000) is None


def test_junit_and_jest_parsing_and_failure_kinds():
    xml = b"""<testsuites><testsuite>
      <testcase classname="tests.ai_generated.test_ai_db_get_user" name="test_ok"/>
      <testcase classname="tests.ai_generated.test_ai_db_get_user" name="test_inj"><failure message="AssertionError: assert 1 is None">tb</failure></testcase>
      <testcase classname="tests.ai_generated.test_ai_db_get_user" name="test_imp"><error message="ModuleNotFoundError: No module named 'app'">tb</error></testcase>
    </testsuite></testsuites>"""
    cases = parse_junit(xml, ["tests/ai_generated/test_ai_db_get_user.py"])
    assert [c.outcome.value for c in cases] == ["passed", "failed", "error"]
    assert [c.failure_kind for c in cases] == [None, "assertion", "import"]
    assert all(c.file == "tests/ai_generated/test_ai_db_get_user.py" for c in cases)
    jest = b'{"testResults": [{"name": "/work/src/src/__ai_tests__/a.f.ai.test.ts", "assertionResults": [{"fullName": "f works", "status": "failed", "failureMessages": ["expect(received).toBe(expected)"]}]}]}'
    (case,) = parse_jest(jest, ["src/__ai_tests__/a.f.ai.test.ts"])
    assert case.failure_kind == "assertion" and case.file == "src/__ai_tests__/a.f.ai.test.ts"
    assert failure_kind("fixture 'db' not found") == "fixture"


def test_junit_parser_resists_entity_expansion():
    bomb = b'<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]><testsuite><testcase name="&lol2;"/></testsuite>'
    with pytest.raises(Exception):
        parse_junit(bomb, ["t.py"])


def test_changed_line_coverage():
    cov = b'{"files": {"app/db.py": {"executed_lines": [1, 4, 5], "missing_lines": [6]}}}'
    assert python_changed_line_coverage(cov, {"app/db.py": [5, 6, 9]}) == 0.5
    ist = b'{"/work/src/src/a.ts": {"statementMap": {"0": {"start": {"line": 2}}, "1": {"start": {"line": 3}}}, "s": {"0": 1, "1": 0}}}'
    assert istanbul_changed_line_coverage(ist, {"src/a.ts": [2, 3]}) == 0.5


def test_request_signatures_and_replay_protection():
    body, archive = b'{"job_id": "x"}', b"tar"
    ts, sig = sign_request("s3cret", body, archive)
    assert verify_request("s3cret", body, archive, ts, sig)
    assert not verify_request("other", body, archive, ts, sig)
    assert not verify_request("s3cret", body, b"tampered", ts, sig)
    old_ts, old_sig = sign_request("s3cret", body, archive, timestamp=int(time.time()) - 3600)
    assert not verify_request("s3cret", body, archive, old_ts, old_sig)
    cache = ReplayCache()
    assert cache.check_and_add("job-1") and not cache.check_and_add("job-1")


def test_webhook_signature():
    body = b'{"action": "opened"}'
    assert verify_signature("secret", body, sign("secret", body))
    assert not verify_signature("secret", body, sign("other", body))
    assert not verify_signature("secret", body, None)
    assert not verify_signature("secret", body, "sha1=abc")


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("/ai-review approve", ("approve", None)),
        ("LGTM\n/ai-review comment-only\n", ("comment-only", None)),
        ("/ai-review dismiss 0123456789abcdef0123", ("dismiss", "0123456789abcdef0123")),
        ("/ai-review dismiss", ("help", None)),
        ("/ai-review frobnicate", ("help", None)),
        ("please /ai-review approve", None),
        ("", None),
    ],
)
def test_command_parsing(body, expected):
    command = parse_command(body)
    assert (command.name, command.argument) == expected if expected else command is None


def test_changed_modules_missing_from_the_coverage_report_count_as_uncovered():
    cov = json.dumps({"files": {"app/a.py": {"executed_lines": [1], "missing_lines": []}}}).encode()
    assert python_changed_line_coverage(cov, {"app/a.py": [1], "app/b.py": [3]}) == 0.5
    ist = json.dumps({"/work/src/src/a.js": {"statementMap": {"0": {"start": {"line": 1}}}, "s": {"0": 1}}}).encode()
    assert istanbul_changed_line_coverage(ist, {"src/a.js": [1], "src/b.js": [2, 3]}) == round(1 / 3, 4)
