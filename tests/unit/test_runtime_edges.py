"""Edge paths of runtime wiring: local sandbox client, LLM factory, queue tasks, runner app, OSV parsers, rendering."""

from __future__ import annotations

import json
import time
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from prreview.config import Settings
from prreview.domain.models import SandboxRun
from prreview.github import render
from prreview.llm import factory
from prreview.queue import handlers, maintenance, tasks
from prreview.sandbox import local
from prreview.sandbox.client import SandboxError
from prreview.sandbox.protocol import JobRequest, JobResponse, StaticScanSpec, TestRunSpec, ToolOutput, sign_request
from prreview.sandbox.runner import app as runner_app
from prreview.sandbox.runner.config import RunnerSettings
from prreview.tools.osv import Dependency, OSVClient, dependency_changes, parse_dependencies


# --------------------------------------------------------------------------- LocalDockerSandbox
class FakeExecutor:
    def __init__(self, response: JobResponse) -> None:
        self.response = response
        self.requests: list[JobRequest] = []

    def run_job(self, request: JobRequest, archive: bytes) -> JobResponse:
        self.requests.append(request)
        return self.response.model_copy(update={"job_id": request.job_id})


def _local(monkeypatch, response: JobResponse) -> local.LocalDockerSandbox:
    from prreview.sandbox.runner import executor as executor_module

    fake = FakeExecutor(response)
    monkeypatch.setattr(executor_module, "DockerExecutor", lambda settings: fake)
    return local.LocalDockerSandbox(RunnerSettings(_env_file=None), max_concurrency=1)  # type: ignore[call-arg]


async def test_local_sandbox_completes_missing_scanner_results(monkeypatch):
    sandbox = _local(monkeypatch, JobResponse(job_id="x", status="ok", static={"bandit": ToolOutput(exit_code=0)}))
    outputs = await sandbox.static_scan(installation_id=1, archive=b"", spec=StaticScanSpec(paths=["a.py"]))
    assert outputs["bandit"].exit_code == 0
    assert outputs["opengrep"].error == "no result returned by the sandbox runner"
    assert sandbox.executor.requests[0].job_id.startswith("scan-")  # type: ignore[attr-defined]


async def test_local_sandbox_raises_when_the_scan_job_fails(monkeypatch):
    sandbox = _local(monkeypatch, JobResponse(job_id="x", status="error", error="ImageNotFound"))
    with pytest.raises(SandboxError, match="static scan failed: error ImageNotFound"):
        await sandbox.static_scan(installation_id=1, archive=b"", spec=StaticScanSpec())


async def test_local_sandbox_returns_test_runs_or_an_explicit_failure(monkeypatch):
    spec = TestRunSpec(snapshot="base", ecosystem="python", framework="pytest", test_files={"t.py": ""})
    run = SandboxRun(snapshot="base", install_ok=True, exit_code=0)
    ok = _local(monkeypatch, JobResponse(job_id="x", status="ok", tests=run))
    assert (await ok.run_tests(installation_id=1, archive=b"", spec=spec)).exit_code == 0
    failed = _local(monkeypatch, JobResponse(job_id="x", status="timeout"))
    result = await failed.run_tests(installation_id=1, archive=b"", spec=spec)
    assert (result.snapshot, result.install_ok, result.error) == ("base", False, "timeout")


# --------------------------------------------------------------------------- LLM factory
def _settings(**update: Any) -> Settings:
    return Settings(_env_file=None, environment="test", **update)  # type: ignore[call-arg]


@pytest.mark.parametrize(
    ("provider", "message"),
    [
        ("google_genai", "PRREVIEW_GOOGLE_API_KEY"),
        ("google_vertexai", "PRREVIEW_VERTEX_PROJECT"),
        ("openai", "PRREVIEW_OPENAI_API_KEY"),
        ("anthropic", "PRREVIEW_ANTHROPIC_API_KEY"),
        ("fake", "ScriptedLLM"),
        ("none", "PRREVIEW_LLM_PROVIDER=none"),
    ],
)
def test_factory_explains_what_is_missing(provider, message):
    with pytest.raises(factory.ProviderNotConfiguredError, match=message):
        factory.make_chat_model(provider, "model", _settings())


def test_factory_builds_configured_providers_without_network():
    gemini = factory.make_chat_model("google_genai", "gemini-x", _settings(google_api_key=SecretStr("k")))
    assert type(gemini).__name__ == "ChatGoogleGenerativeAI"
    compatible = factory.make_chat_model(
        "openai", "qwen", _settings(openai_api_key=SecretStr("k"), openai_base_url="http://ollama:11434/v1")
    )
    assert type(compatible).__name__ == "ChatOpenAI"
    claude = factory.make_chat_model("anthropic", "claude-x", _settings(anthropic_api_key=SecretStr("k")))
    assert type(claude).__name__ == "ChatAnthropic"


def test_structured_method_defaults_and_override():
    assert factory.structured_method("anthropic") == "function_calling"
    assert factory.structured_method("google_genai") == "json_schema"
    assert factory.structured_method("openai", "json_mode") == "json_mode"


# --------------------------------------------------------------------------- queue tasks
@pytest.fixture
def recorded(monkeypatch) -> list[tuple[str, dict[str, Any]]]:
    calls: list[tuple[str, dict[str, Any]]] = []
    resources = SimpleNamespace(
        settings="settings", sessions="sessions", github="github", graph=SimpleNamespace(checkpointer="cp")
    )

    async def get_resources() -> Any:
        return resources

    def recorder(name: str, result: Any = None):
        async def call(*args: Any, **kwargs: Any) -> Any:
            calls.append((name, {"args": args, **kwargs}))
            return result

        return call

    monkeypatch.setattr(tasks, "get_resources", get_resources)
    monkeypatch.setattr(tasks, "ProcrastinateEnqueuer", lambda sessions, settings: "enqueuer")
    monkeypatch.setattr(handlers, "handle_review", recorder("review"))
    monkeypatch.setattr(handlers, "handle_resume", recorder("resume"))
    monkeypatch.setattr(handlers, "handle_check_action", recorder("check", "dispatched"))
    monkeypatch.setattr(handlers, "handle_command", recorder("command", "queued"))
    monkeypatch.setattr(maintenance, "recover_stalled_jobs", recorder("stalled", {"stalled": 0}))
    monkeypatch.setattr(maintenance, "expire_stale_approvals", recorder("approvals", 0))
    monkeypatch.setattr(maintenance, "purge_expired_data", recorder("purge", {"runs": 0}))
    return calls


async def test_queue_tasks_delegate_to_the_handlers(recorded):
    await tasks.review_pull_request.func(
        run_id="r", installation_id=1, repo_id=2, owner="o", repo_name="n", number=3, head_sha="s", private=False
    )
    await tasks.resume_pull_request_review.func(run_id="r", interrupt_id="i", action="publish", actor="a", source="s")
    await tasks.check_run_action.func(installation_id=1)
    await tasks.pr_command.func(installation_id=1)
    context = SimpleNamespace(app=SimpleNamespace(job_manager="jobs"))
    await tasks.recover_stalled_jobs.func(context, timestamp=0)
    await tasks.expire_stale_approvals.func(timestamp=0)
    await tasks.purge_expired_data.func(context, timestamp=0)
    names = [name for name, _ in recorded]
    assert names == ["review", "resume", "check", "command", "stalled", "approvals", "purge"]
    assert recorded[0][1]["private"] is False and recorded[2][1]["args"][1] == "enqueuer"
    assert recorded[4][1]["args"][-1] == "jobs" and recorded[6][1]["jobs"] == "jobs"


# --------------------------------------------------------------------------- sandbox runner app
class JanitorExecutor:
    runtime = "runc"

    def __init__(self, settings: RunnerSettings) -> None:
        self.janitor_runs = 0

    def janitor(self) -> int:
        self.janitor_runs += 1
        return 3

    def run_job(self, job: JobRequest, data: bytes) -> JobResponse:
        return JobResponse(job_id=job.job_id, status="ok", static={})


def _post(client: TestClient, secret: str, body: bytes, archive: bytes = b"tar") -> httpx.Response:
    ts, sig = sign_request(secret, body, archive)
    return client.post(
        "/v1/jobs",
        files={"request": ("request.json", body), "archive": ("archive.tar.gz", archive)},
        headers={"X-Sandbox-Timestamp": ts, "X-Sandbox-Signature": sig},
    )


def test_runner_app_creates_its_executor_and_cleans_up_on_startup(monkeypatch):
    from prreview.sandbox.runner import executor as executor_module

    monkeypatch.setattr(executor_module, "DockerExecutor", JanitorExecutor)
    settings = RunnerSettings(_env_file=None, shared_secret=SecretStr("s" * 32), max_archive_bytes=8)  # type: ignore[call-arg]
    app = runner_app.create_runner_app(settings)
    with TestClient(app) as client:
        assert app.state.executor.janitor_runs == 1
        assert client.get("/healthz").json() == {"status": "ok", "runtime": "runc"}
        assert _post(client, "s" * 32, b"{}", archive=b"x" * 9).status_code == 413
        assert _post(client, "s" * 32, b"not json").status_code == 422
        job = JobRequest(job_id="job-00000001", installation_id=1, spec=StaticScanSpec()).model_dump_json().encode()
        assert _post(client, "s" * 32, job).status_code == 200


def test_replay_cache_forgets_expired_and_excess_ids(monkeypatch):
    cache = runner_app.ReplayCache(ttl_s=10, max_items=2)
    now = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    assert cache.check_and_add("a") and cache.check_and_add("b") and cache.check_and_add("c")
    assert not cache.check_and_add("c")
    now[0] += 11
    assert cache.check_and_add("a"), "expired ids are accepted again"


# --------------------------------------------------------------------------- OSV dependency parsers
def test_dependency_parsers_cover_every_supported_lockfile():
    pnpm = "packages:\n  /lodash@4.17.20:\n    resolution: {}\n  /@scope/pkg@1.2.3(react@18.0.0):\n    resolution: {}\n"
    assert parse_dependencies("pnpm-lock.yaml", pnpm) == {
        Dependency("npm", "lodash", "4.17.20"),
        Dependency("npm", "@scope/pkg", "1.2.3"),
    }
    uv_lock = '[[package]]\nname = "Flask_Cors"\nversion = "3.0.9"\n\n[[package]]\nname = "local"\nsource = { editable = "." }\n'
    assert parse_dependencies("uv.lock", uv_lock) == {Dependency("PyPI", "flask-cors", "3.0.9")}
    pipfile = json.dumps({"default": {"requests": {"version": "==2.19.0"}}, "develop": {"x": {"version": "*"}}})
    assert parse_dependencies("Pipfile.lock", pipfile) == {Dependency("PyPI", "requests", "2.19.0")}
    package_json = json.dumps({"dependencies": {"lodash": "4.17.20", "react": "^18.0.0"}, "devDependencies": {}})
    assert parse_dependencies("package.json", package_json) == {Dependency("npm", "lodash", "4.17.20")}
    lock_v1 = json.dumps({"dependencies": {"a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}}}})
    assert parse_dependencies("package-lock.json", lock_v1) == {
        Dependency("npm", "a", "1.0.0"),
        Dependency("npm", "b", "2.0.0"),
    }
    assert parse_dependencies("poetry.lock", "not = [valid") == set()
    assert parse_dependencies("README.md", "lodash 4.17.20") == set()


def test_dependency_changes_need_head_content():
    assert dependency_changes("package.json", '{"dependencies": {}}', None) == set()
    added = dependency_changes("package.json", '{"dependencies": {}}', '{"dependencies": {"lodash": "4.17.20"}}')
    assert added == {Dependency("npm", "lodash", "4.17.20")}


async def test_osv_scan_without_packages_makes_no_request():
    def refuse(request: httpx.Request) -> httpx.Response:
        raise AssertionError("no request expected")

    assert await OSVClient(transport=httpx.MockTransport(refuse)).scan({"package.json": set()}, {}) == []


# --------------------------------------------------------------------------- rendering helpers
def test_cut_lines_closes_an_open_fence_at_the_cut():
    text = "intro\n```python\n" + "x = 1\n" * 200
    cut = render._cut_lines(text, 300)
    assert cut.endswith("…(truncated)\n") and "\n```\n\n…(truncated)" in cut
    assert render._cut_lines("short", 300) == "short"
    closed = "```\ncode\n```\n" + "tail line\n" * 100
    assert "\n```\n\n…(truncated)" not in render._cut_lines(closed, 200)


def test_check_output_sanitises_the_title_and_unknown_languages_get_no_fence_tag():
    output = render.check_output(title="SQLi ![x](https://evil.example/p.png)", summary_md="ok", findings=[])
    assert "](" not in output["title"] and output["summary"] == "ok"
    assert render.lang_hint("Makefile") == ""
