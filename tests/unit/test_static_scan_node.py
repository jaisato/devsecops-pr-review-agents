"""static_scan / sandbox_executor nodes: secret scanning of every changed text file and graceful degradation."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest
from langgraph.runtime import Runtime

from prreview.diff.parser import build_changed_file
from prreview.domain.models import ChangedFile, FileStatus, GeneratedTest, Language, PullRequestRef, TestPurpose
from prreview.github.fake import FakeGitHub
from prreview.graph import builder
from prreview.graph.context import MemoryRecorder, ReviewContext
from prreview.graph.nodes import sandbox_executor as sandbox_node
from prreview.graph.nodes import static_scan as static_node
from prreview.llm.client import ScriptedLLM
from prreview.repo_config import RepoConfig
from prreview.sandbox.client import HttpSandboxClient, SandboxError, SandboxTimeoutError
from prreview.sandbox.fake import FakeSandbox
from prreview.sandbox.protocol import StaticScanSpec, TestRunSpec, ToolOutput

TOKEN = "ghp_" + "9fK2aB7cD1eF3gH5iJ7kL9mN1oP3qR5sT7uV"
BASE = {"README.md": "# shop\n", "deploy/config.yml": "service: shop\nreplicas: 2\n"}
HEAD = {
    **BASE,
    ".env": f"DEBUG=1\nGITHUB_TOKEN={TOKEN}\n",
    "deploy/config.yml": f"service: shop\nreplicas: 2\ngithub_token: {TOKEN}\n",
}


async def _state_and_ctx(settings, head: dict[str, str], sandbox: Any) -> tuple[dict[str, Any], ReviewContext]:
    gh = FakeGitHub()
    gh.add_repo("acme", "shop", repo_id=42)
    gh.add_pull_request("acme", "shop", base_files=BASE, head_files=head, number=7, title="Configure deploy")
    raw = await gh.list_pull_request_files("acme", "shop", 7)
    pull = await gh.get_pull_request("acme", "shop", 7)
    pr = PullRequestRef(
        installation_id=1,
        repo_id=42,
        owner="acme",
        repo="shop",
        number=7,
        head_sha=pull["head"]["sha"],
        base_sha=pull["base"]["sha"],
        base_ref="main",
    )
    state = {
        "run_id": "run-cx1",
        "pr": pr,
        "changed_files": [build_changed_file(r, RepoConfig())[0] for r in raw],
        "head_contents": {},
    }
    ctx = ReviewContext(settings=settings, github=gh, llm=ScriptedLLM({}), recorder=MemoryRecorder(), sandbox=sandbox)
    return state, ctx


def _gitleaks(spec: StaticScanSpec, _archive: bytes) -> dict[str, ToolOutput]:
    """What the sandbox reports for HEAD: the token in .env and in the YAML file, plus one on an old line."""
    items = [
        {
            "RuleID": "github-pat",
            "File": ".env",
            "StartLine": 2,
            "Entropy": 4.8,
            "Placeholder": False,
            "Verified": True,
        },
        {
            "RuleID": "github-pat",
            "File": "deploy/config.yml",
            "StartLine": 3,
            "Entropy": 4.8,
            "Placeholder": False,
            "Verified": True,
        },
        {"RuleID": "generic-api-key", "File": "deploy/config.yml", "StartLine": 1, "Entropy": 3.1},
    ]
    return {
        "bandit": ToolOutput(skipped="no Python files to scan"),
        "opengrep": ToolOutput(skipped="no Python or JavaScript/TypeScript files to scan"),
        "gitleaks": ToolOutput(exit_code=0, stdout=json.dumps(items)),
    }


async def test_secrets_added_to_non_source_files_are_reported(settings):
    sandbox = FakeSandbox(static_outputs=_gitleaks)
    state, ctx = await _state_and_ctx(settings, HEAD, sandbox)
    assert not any(f.reviewable for f in state["changed_files"])  # no Python/JS file in this pull request

    update = await static_node.static_scan(state, Runtime(context=ctx))  # type: ignore[arg-type]

    (spec,) = sandbox.static_calls
    assert spec.paths == [] and spec.secret_paths == [".env", "deploy/config.yml"]
    assert spec.added_lines == {".env": [(1, 2)], "deploy/config.yml": [(3, 3)]}
    found = sorted(
        (f.tool, f.location.path, f.location.start_line, f.severity.value) for f in update["static_findings"]
    )
    assert found == [("gitleaks", ".env", 2, "critical"), ("gitleaks", "deploy/config.yml", 3, "critical")]
    assert update["errors"] == []


def _changed(path: str, **fields: Any) -> ChangedFile:
    return ChangedFile(path=path, status=fields.pop("status", FileStatus.MODIFIED), **fields)


def test_secret_scan_targets_cover_every_changed_text_file():
    files = [
        _changed("app.py", language=Language.PYTHON, patch="@@ -1 +1,2 @@\n x\n+y", added_lines=[2]),
        _changed(".npmrc", patch="@@ -0,0 +1 @@\n+//registry.npmjs.org/:_authToken=x", added_lines=[1]),
        _changed("dist/app.min.js", patch="@@ -1 +1 @@\n-a\n+b", added_lines=[1], skipped_reason="generated file"),
        _changed("huge.sql", patch=None, additions=40000, skipped_reason="patch unavailable (too large)"),
        _changed("logo.png", patch=None, additions=0, skipped_reason="binary or empty change"),
        _changed("old.env", status=FileStatus.REMOVED, patch="@@ -1 +0,0 @@\n-A=1", removed_lines=[1]),
        _changed("notes.txt", patch="@@ -1,2 +1 @@\n x\n-y", removed_lines=[2]),
        _changed("vendor/lib", patch=f"@@ -1 +1 @@\n-Subproject commit {'a' * 40}\n+Subproject commit {'b' * 40}"),
    ]
    files[-1].added_lines = [1]
    assert static_node.secret_scan_targets(files) == {
        "app.py": {2},
        ".npmrc": {1},
        "dist/app.min.js": {1},
        "huge.sql": None,
    }


@pytest.mark.parametrize(
    "error", [SandboxError("runner returned HTTP 500"), SandboxTimeoutError("no response"), TimeoutError()]
)
async def test_static_scan_degrades_when_the_sandbox_fails(settings, error):
    class FailingSandbox(FakeSandbox):
        async def static_scan(self, **_: Any) -> dict[str, ToolOutput]:
            raise error

    state, ctx = await _state_and_ctx(settings, HEAD, FailingSandbox())
    update = await static_node.static_scan(state, Runtime(context=ctx))  # type: ignore[arg-type]
    assert update["static_findings"] == []
    (message,) = update["errors"]
    assert "sandbox unavailable" in message and "secret scanning skipped" in message


async def test_static_scan_stops_waiting_at_its_budget(settings, monkeypatch):
    class HangingSandbox(FakeSandbox):
        async def static_scan(self, **_: Any) -> dict[str, ToolOutput]:
            await asyncio.sleep(30)
            return {}

    monkeypatch.setattr(static_node, "SANDBOX_BUDGET_S", 0.05)
    state, ctx = await _state_and_ctx(settings, HEAD, HangingSandbox())
    update = await static_node.static_scan(state, Runtime(context=ctx))  # type: ignore[arg-type]
    assert update["errors"] == ["static_scan: sandbox unavailable (TimeoutError); SAST and secret scanning skipped"]


async def test_sandbox_executor_stops_waiting_at_its_budget(settings, monkeypatch):
    class HangingSandbox(FakeSandbox):
        async def run_tests(self, **_: Any) -> Any:
            await asyncio.sleep(30)

    monkeypatch.setattr(sandbox_node, "SANDBOX_BUDGET_S", 0.05)
    state, ctx = await _state_and_ctx(settings, HEAD, HangingSandbox())
    state["generated_tests"] = [
        GeneratedTest(
            id="t1",
            path="tests/ai_generated/test_ai_x.py",
            language=Language.PYTHON,
            framework="pytest",
            purpose=TestPurpose.FUNCTIONAL,
            target_symbol="app.py::f",
            content="def test_x():\n    assert True\n",
        )
    ]
    state["test_iteration"] = 1
    update = await sandbox_node.sandbox_executor(state, Runtime(context=ctx))  # type: ignore[arg-type]
    assert update["errors"] == ["sandbox: runner unavailable (SandboxTimeoutError); tests not verified"]
    with pytest.raises(SandboxTimeoutError):
        await sandbox_node.within(0.0, lambda: asyncio.sleep(0))


def test_node_timeouts_leave_room_after_their_sandbox_budgets(settings):
    """A slow or busy runner must degrade the review (recorded error), never trip a LangGraph node timeout."""
    nodes = builder.build_graph().nodes
    static_timeout = nodes["static_scan"].timeout
    sandbox_timeout = nodes["sandbox_executor"].timeout
    assert static_timeout is not None and sandbox_timeout is not None
    assert static_timeout.run_timeout > static_node.SANDBOX_BUDGET_S + static_node.OSV_BUDGET_S + 30
    llm_worst_case = (settings.llm_max_retries + 1) * settings.llm_timeout_s
    assert sandbox_timeout.run_timeout > sandbox_node.SANDBOX_BUDGET_S + llm_worst_case
    client = HttpSandboxClient("http://runner", "s", timeout_s=settings.sandbox_timeout_s)
    assert client.max_duration_s(StaticScanSpec()) < static_node.SANDBOX_BUDGET_S
    assert client.max_duration_s(TestRunSpec(ecosystem="node", framework="vitest")) < sandbox_node.SANDBOX_BUDGET_S


async def _archive_unavailable(*_: Any, **__: Any) -> bytes:
    from prreview.github.gateway import GitHubError

    raise GitHubError("repository archive of acme/shop too large")


async def test_static_scan_degrades_when_the_repository_archive_is_unavailable(settings):
    state, ctx = await _state_and_ctx(settings, HEAD, FakeSandbox())
    ctx.github.download_tarball = _archive_unavailable  # type: ignore[method-assign]
    update = await static_node.static_scan(state, Runtime(context=ctx))  # type: ignore[arg-type]
    assert update["errors"] == [
        "static_scan: repository archive unavailable (GitHubError); SAST and secret scanning skipped"
    ]


async def test_sandbox_executor_degrades_when_the_repository_archive_is_unavailable(settings):
    state, ctx = await _state_and_ctx(settings, HEAD, FakeSandbox())
    ctx.github.download_tarball = _archive_unavailable  # type: ignore[method-assign]
    state["generated_tests"] = [
        GeneratedTest(
            id="t1",
            path="tests/ai_generated/test_ai_x.py",
            language=Language.PYTHON,
            framework="pytest",
            purpose=TestPurpose.FUNCTIONAL,
            target_symbol="app.py::f",
            content="def test_x():\n    assert True\n",
        )
    ]
    state["test_iteration"] = 1
    update = await sandbox_node.sandbox_executor(state, Runtime(context=ctx))  # type: ignore[arg-type]
    assert update["errors"] == ["sandbox: repository archive unavailable (GitHubError); tests not verified"]
