from __future__ import annotations

import httpx
import pytest
from pydantic import SecretStr

from prreview.cli import build_parser
from prreview.domain.models import PullRequestRef, SandboxRun, TestCaseResult, TestOutcome
from prreview.graph.builder import checkpoint_serde, compile_graph
from prreview.graph.context import MemoryRecorder, ReviewContext
from prreview.graph.runner import run_review
from prreview.llm.factory import ProviderNotConfiguredError, make_chat_model, structured_method
from prreview.llm.prompts import numbered
from prreview.observability.langfuse import Tracing, mask
from prreview.sandbox.client import HttpSandboxClient, SandboxError
from prreview.sandbox.protocol import JobRequest, JobResponse, StaticScanSpec, TestRunSpec, ToolOutput
from prreview.sandbox.runner.app import create_runner_app
from prreview.sandbox.runner.config import RunnerSettings
from tests.scenarios import sqli_github, sqli_llm


class FakeExecutor:
    runtime = "fake"

    def __init__(self) -> None:
        self.jobs: list[JobRequest] = []

    def janitor(self) -> int:
        return 0

    def run_job(self, request: JobRequest, archive: bytes) -> JobResponse:
        self.jobs.append(request)
        if isinstance(request.spec, StaticScanSpec):
            return JobResponse(
                job_id=request.job_id, status="ok", static={"bandit": ToolOutput(exit_code=0, stdout='{"results": []}')}
            )
        run = SandboxRun(
            snapshot=request.spec.snapshot,
            install_ok=True,
            cases=[TestCaseResult(test_id="t::x", file="t.py", outcome=TestOutcome.PASSED)],
        )
        return JobResponse(job_id=request.job_id, status="ok", tests=run)


@pytest.fixture
def runner():
    executor = FakeExecutor()
    app = create_runner_app(RunnerSettings(_env_file=None, shared_secret=SecretStr("s3cret")), executor=executor)  # type: ignore[call-arg]
    return app, executor


async def test_client_and_runner_speak_the_signed_protocol(runner):
    app, executor = runner
    transport = httpx.ASGITransport(app=app)
    client = HttpSandboxClient("http://runner", "s3cret", transport=transport)
    outputs = await client.static_scan(installation_id=1, archive=b"tar", spec=StaticScanSpec(paths=["a.py"]))
    assert outputs["bandit"].exit_code == 0
    run = await client.run_tests(
        installation_id=1,
        archive=b"tar",
        spec=TestRunSpec(ecosystem="python", framework="pytest", test_files={"t.py": "x"}),
    )
    assert run.cases[0].outcome is TestOutcome.PASSED
    assert len(executor.jobs) == 2

    wrong = HttpSandboxClient("http://runner", "other-secret", transport=transport)
    with pytest.raises(SandboxError, match="401"):
        await wrong.static_scan(installation_id=1, archive=b"tar", spec=StaticScanSpec())

    async with httpx.AsyncClient(transport=transport, base_url="http://runner") as raw:
        from prreview.sandbox.protocol import sign_request

        body = JobRequest(job_id="replayed-job-01", installation_id=1, spec=StaticScanSpec()).model_dump_json().encode()
        ts, sig = sign_request("s3cret", body, b"tar")
        files = {"request": ("r.json", body), "archive": ("a.tgz", b"tar")}
        headers = {"X-Sandbox-Timestamp": ts, "X-Sandbox-Signature": sig}
        assert (await raw.post("/v1/jobs", files=files, headers=headers)).status_code == 200
        assert (await raw.post("/v1/jobs", files=files, headers=headers)).status_code == 409
        assert (await raw.get("/healthz")).json()["runtime"] == "fake"


def test_model_factory_is_provider_agnostic(settings):
    with pytest.raises(ProviderNotConfiguredError):
        make_chat_model("google_genai", "gemini-3.8-flash", settings)
    configured = settings.model_copy(update={"google_api_key": SecretStr("test-key")})
    model = make_chat_model("google_genai", "gemini-3.8-flash", configured)
    assert type(model).__name__ == "ChatGoogleGenerativeAI"
    with pytest.raises(ProviderNotConfiguredError):
        make_chat_model("google_vertexai", "gemini-3.8-flash", settings)
    with pytest.raises(ProviderNotConfiguredError):
        make_chat_model("fake", "x", settings)
    assert structured_method("anthropic") == "function_calling"
    assert structured_method("google_genai") == "json_schema"
    assert structured_method("openai", "function_calling") == "function_calling"


def test_langfuse_mask_and_disabled_tracing(settings):
    masked = mask(
        data={"prompt": "token ghp_abcdefghijklmnopqrstuvwxyz0123456789", "items": ["AKIAABCDEFGHIJKLMNOP", 3]}
    )
    assert (
        "ghp_" not in masked["prompt"] and masked["items"][0] == "[REDACTED:aws_access_key]" and masked["items"][1] == 3
    )
    pr = PullRequestRef(
        installation_id=1, repo_id=1, owner="o", repo="r", number=1, head_sha="h", base_sha="b", base_ref="main"
    )
    with Tracing(settings).review("run", pr) as handle:
        assert handle.trace_id is None and handle.callbacks == []


async def test_internal_failure_marks_run_failed_and_closes_check_run(settings):
    gh = sqli_github()

    class ExplodingSandbox:
        async def static_scan(self, **_: object) -> dict:
            raise RuntimeError("boom")

        async def run_tests(self, **_: object) -> SandboxRun:
            raise RuntimeError("boom")

    recorder = MemoryRecorder()
    ctx = ReviewContext(settings=settings, github=gh, llm=sqli_llm(), recorder=recorder, sandbox=ExplodingSandbox())
    from langgraph.checkpoint.memory import InMemorySaver

    graph = compile_graph(checkpointer=InMemorySaver(serde=checkpoint_serde()))
    pr = PullRequestRef(
        installation_id=1, repo_id=42, owner="acme", repo="shop", number=7, head_sha="", base_sha="", base_ref="main"
    )
    with pytest.raises(RuntimeError, match="boom"):
        await run_review(graph, ctx, Tracing(settings), run_id="run-fail", pr=pr)
    assert recorder.runs["run-fail"]["status"] == "failed"
    (check,) = gh.check_runs.values()
    assert check["conclusion"] == "neutral" and check["output"]["title"] == "Review failed"
    assert gh.reviews == []


def test_numbered_windows_long_files_around_focus():
    source = "\n".join(f"line {i}" for i in range(1, 1001))
    view = numbered(source, focus={500}, context=2, max_lines=50)
    assert ">  500 | line 500" in view and "  498 | line 498" in view and "line 1\n" not in view
    assert view.count("...") == 2


def test_cli_parser_exposes_operational_commands():
    parser = build_parser()
    assert parser.parse_args(["allowlist", "acme", "--quota", "5"]).quota == 5
    assert parser.parse_args(["kill-switch", "on"]).state == "on"
    assert parser.parse_args(["eval", "--llm", "none", "--systems", "sast_only"]).systems == "sast_only"
    assert parser.parse_args(["worker", "--concurrency", "4"]).concurrency == 4
    with pytest.raises(SystemExit):
        parser.parse_args(["kill-switch", "maybe"])


@pytest.mark.parametrize("secret", ["", "  ", "dev-sandbox-secret", "change-me-too"])
def test_runner_refuses_empty_or_published_secrets_outside_dev(secret):
    from prreview.config import InsecureConfigurationError

    settings = RunnerSettings(_env_file=None, shared_secret=SecretStr(secret), environment="prod")  # type: ignore[call-arg]
    with pytest.raises(InsecureConfigurationError, match="PRREVIEW_SANDBOX_SHARED_SECRET"):
        settings.require_strong_secret()
    RunnerSettings(_env_file=None, shared_secret=SecretStr(secret), environment="dev").require_strong_secret()  # type: ignore[call-arg]
    RunnerSettings(_env_file=None, shared_secret=SecretStr("a" * 64), environment="prod").require_strong_secret()  # type: ignore[call-arg]


@pytest.mark.parametrize("secret", ["dev-webhook-secret-change-me", "dev-sandbox-secret-change-me", "my-CHANGEME-1"])
def test_template_placeholders_are_rejected_outside_dev(secret):
    from prreview.config import InsecureConfigurationError, Settings

    with pytest.raises(ValueError, match="publicly known development value"):
        Settings(_env_file=None, environment="prod", github_webhook_secret=SecretStr(secret))  # type: ignore[call-arg]
    runner = RunnerSettings(_env_file=None, shared_secret=SecretStr(secret), environment="prod")  # type: ignore[call-arg]
    with pytest.raises(InsecureConfigurationError):
        runner.require_strong_secret()
