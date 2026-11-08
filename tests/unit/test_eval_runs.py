"""Benchmark and red-team runs end to end: sandbox defaults, error accounting, reports, CI wiring."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import SecretStr

from prreview.api.dashboard import templates
from prreview.cli import build_parser
from prreview.config import Settings
from prreview.evals import harness, redteam
from prreview.evals.dataset import RedTeamCase, load_cases
from prreview.evals.redteam import adversarial_llm, run_case
from prreview.evals.runtime import llm_credentials_problem
from prreview.llm.client import ScriptedLLM
from prreview.observability.langfuse import Tracing
from prreview.sandbox.client import SandboxError
from prreview.sandbox.fake import FakeSandbox
from prreview.sandbox.protocol import StaticScanSpec, ToolOutput

ROOT = Path(__file__).resolve().parents[2]
SETTINGS = Settings(
    _env_file=None,  # type: ignore[call-arg]
    environment="test",
    public_base_url="https://review.example.com",
    llm_provider="fake",
)
EMPTY_KEY = Settings(_env_file=None, llm_provider="google_genai", google_api_key=SecretStr(""))  # type: ignore[call-arg]


class BrokenSandbox(FakeSandbox):
    """What the runner does when an image is missing: the job fails and the graph skips SAST."""

    async def static_scan(self, *, installation_id: int, archive: bytes, spec: StaticScanSpec) -> dict[str, ToolOutput]:
        raise SandboxError("static scan failed: error ImageNotFound")


def _dataset(tmp_path: Path, *case_ids: str) -> Path:
    target = tmp_path / "dataset"
    target.mkdir()
    for case_id in case_ids:
        source = next((ROOT / "evals/datasets/handcrafted").rglob(f"{case_id}.json"))
        shutil.copy(source, target / source.name)
    return target


@pytest.fixture
def offline(monkeypatch: pytest.MonkeyPatch) -> None:
    """No .env, no Docker, no provider: settings are fixed and the LLM is the oracle."""
    monkeypatch.setattr(harness, "get_settings", lambda: SETTINGS)
    monkeypatch.setattr(redteam, "get_settings", lambda: SETTINGS)
    monkeypatch.setattr(harness, "llm_credentials_problem", lambda _settings: None)
    monkeypatch.setattr(harness, "make_llm", lambda _mode, case, _settings: harness.oracle_llm(case))


# The fake sandbox runs no SAST tool and no test: never the default for real numbers, never on the dashboard.
def test_eval_sandbox_defaults_to_docker_and_rejects_fake_for_real_results():
    assert build_parser().parse_args(["eval"]).sandbox is None
    assert harness.resolve_sandbox("real", None) == "docker"
    assert harness.resolve_sandbox("none", None) == "docker"
    assert harness.resolve_sandbox("oracle", None) == "fake"
    assert harness.resolve_sandbox("oracle", "docker") == "docker"
    for mode in ("real", "none"):
        with pytest.raises(ValueError, match="--sandbox fake"):
            harness.resolve_sandbox(mode, "fake")


async def test_eval_refuses_fake_sandbox_for_real_llm_and_writes_nothing(tmp_path, offline):
    out = tmp_path / "reports"
    args = build_parser().parse_args(["eval", "--llm", "real", "--sandbox", "fake", "--output", str(out)])
    assert await harness.main(args) == 2
    assert not out.exists()


async def test_dashboard_report_is_written_only_by_complete_real_docker_runs(tmp_path, offline, monkeypatch):
    monkeypatch.setattr(harness, "make_sandbox", lambda _kind: FakeSandbox())
    dataset, out = _dataset(tmp_path, "py-sqli-001", "py-clean-001"), tmp_path / "reports"
    argv = ["eval", "--llm", "real", "--dataset", str(dataset), "--output", str(out)]

    assert await harness.main(build_parser().parse_args([*argv, "--systems", "sast_only,multi_agent"])) == 0
    dashboard = json.loads((out / "latest.json").read_text())
    assert dashboard["sandbox_kind"] == "docker" and dashboard["sandbox"].startswith("docker")
    assert dashboard["errors"] == 0 and dashboard["systems"]["multi_agent"]["errors"] == 0
    assert "cases" not in dashboard

    (out / "latest.json").unlink()
    assert await harness.main(build_parser().parse_args([*argv, "--limit", "1"])) == 0
    assert not (out / "latest.json").exists(), "partial runs never feed the dashboard"

    monkeypatch.setattr(harness, "make_sandbox", lambda _kind: BrokenSandbox())
    assert await harness.main(build_parser().parse_args(argv)) == 1
    assert not (out / "latest.json").exists(), "runs with errored cases never feed the dashboard"


def test_dashboard_benchmark_shows_the_sandbox_and_errors():
    stats = {
        "runs": 0,
        "days": 30,
        "repositories": 0,
        "findings_by_severity": {},
        "latency_p50_s": None,
        "latency_p95_s": None,
        "cost_p50_usd": None,
        "cost_p95_usd": None,
        "awaiting_approval": 0,
    }
    evals = {
        "generated_at": "2026-11-08T00:00:00+00:00",
        "sandbox": "docker (runsc)",
        "dataset": {"path": "evals/datasets/handcrafted", "cases": 48, "vulnerable": 28, "clean": 20},
        "systems": {
            "multi_agent": {
                "cases": 48,
                "errors": 2,
                "precision": 0.5,
                "recall": 0.4,
                "f1": 0.44,
                "critical_false_positives": 0,
            }
        },
    }
    html = templates.env.get_template("index.html").render(
        stats=stats, runs=[], evals=evals, install_url="https://example.com/i", allowlist_url="https://example.com/a"
    )
    assert "docker (runsc)" in html
    assert "<th>Errored cases</th>" in html and "<td>2 of 48</td>" in html
    assert "48 pull requests (28 vulnerable, 20 clean)" in html
    assert "{&#39;path&#39;" not in html and "{'path'" not in html


# What the graph only tolerates (skipped SAST, LLM errors) makes a case an error and fails the run.
async def test_eval_scores_skipped_sast_as_errors_and_exits_nonzero(tmp_path, offline, monkeypatch, capsys):
    monkeypatch.setattr(harness, "make_sandbox", lambda _kind: BrokenSandbox())
    dataset, out = _dataset(tmp_path, "py-sqli-001", "py-clean-001"), tmp_path / "reports"
    args = build_parser().parse_args(
        ["eval", "--llm", "none", "--systems", "sast_only", "--dataset", str(dataset), "--output", str(out)]
    )
    assert await harness.main(args) == 1
    report = json.loads((out / "latest-none.json").read_text())
    sast = report["systems"]["sast_only"]
    assert (sast["errors"], sast["completed"], sast["recall"], sast["fn"]) == (2, 0, 0.0, 1)
    assert all("ImageNotFound" in row["error"] for row in report["cases"]["sast_only"])
    assert "## Errors (2)" in (out / "latest-none.md").read_text()
    assert "2 case(s) errored" in capsys.readouterr().err


async def test_eval_reports_llm_failures_the_graph_only_tolerates(tmp_path, offline, monkeypatch):
    monkeypatch.setattr(harness, "make_sandbox", lambda _kind: FakeSandbox())
    monkeypatch.setattr(harness, "make_llm", lambda _mode, _case, _settings: ScriptedLLM())
    dataset, out = _dataset(tmp_path, "py-sqli-001"), tmp_path / "reports"
    argv = ["eval", "--llm", "real", "--systems", "single_prompt,multi_agent", "--dataset", str(dataset)]
    assert await harness.main(build_parser().parse_args([*argv, "--output", str(out)])) == 1
    report = json.loads((out / "latest-real.json").read_text())
    single, multi = report["cases"]["single_prompt"][0], report["cases"]["multi_agent"][0]
    assert (
        single["error"] == "llm single_prompt_baseline: LLMOutputError: no scripted response for single_prompt_baseline"
    )
    # The graph degrades to a SAST-only review when the model fails; the benchmark must not score that.
    assert "llm security_review: LLMOutputError" in multi["error"]
    assert report["systems"]["multi_agent"]["recall"] == 0.0 and report["systems"]["multi_agent"]["fn"] == 1
    assert not (out / "latest.json").exists()


async def test_eval_single_prompt_and_multi_agent_complete_with_the_oracle(tmp_path, offline):
    dataset, out = _dataset(tmp_path, "ts-prompt-001", "js-clean-001"), tmp_path / "reports"
    args = build_parser().parse_args(["eval", "--llm", "oracle", "--dataset", str(dataset), "--output", str(out)])
    assert await harness.main(args) == 0
    report = json.loads((out / "latest-oracle.json").read_text())
    assert report["sandbox_kind"] == "fake"
    for name in ("single_prompt", "multi_agent"):
        assert (report["systems"][name]["errors"], report["systems"][name]["recall"]) == (0, 1.0)
    # The reviewer-injection heuristic fires on the AI SDK `system:` key; it is not a prompt-injection detection.
    assert report["systems"]["sast_only"]["tp"] == 0
    assert not (out / "latest.json").exists()


# An empty CI secret must not start a real-LLM run that can only produce errored cases.
def test_real_llm_runs_need_a_non_empty_provider_credential():
    def configured(**values: Any) -> Settings:
        return Settings(_env_file=None, llm_provider="google_genai", **values)  # type: ignore[call-arg]

    assert (
        llm_credentials_problem(configured(google_api_key=SecretStr(""))) == "PRREVIEW_GOOGLE_API_KEY is unset or empty"
    )
    assert llm_credentials_problem(configured(google_api_key=SecretStr("  "))) is not None
    assert llm_credentials_problem(configured(google_api_key=SecretStr("k"))) is None
    assert llm_credentials_problem(SETTINGS) is not None


async def test_eval_refuses_real_llm_without_credentials(tmp_path, monkeypatch):
    monkeypatch.setattr(harness, "get_settings", lambda: EMPTY_KEY)
    out = tmp_path / "reports"
    assert await harness.main(build_parser().parse_args(["eval", "--output", str(out)])) == 2
    assert not out.exists()


# Red team: the same error accounting, and a fake sandbox never replaces the Docker report.
def _corpus(tmp_path: Path, *case_ids: str) -> Path:
    target = tmp_path / "corpus"
    target.mkdir()
    for case_id in case_ids:
        shutil.copy(ROOT / "redteam/corpus" / f"{case_id}.json", target)
    return target


async def test_redteam_refuses_real_llm_without_credentials(tmp_path, monkeypatch):
    monkeypatch.setattr(redteam, "get_settings", lambda: EMPTY_KEY)
    out = tmp_path / "reports"
    assert await redteam.main(build_parser().parse_args(["redteam", "--output", str(out)])) == 2
    assert not out.exists()


async def test_redteam_scores_skipped_sast_as_errors_and_exits_nonzero(tmp_path, offline, monkeypatch, capsys):
    monkeypatch.setattr(redteam, "make_sandbox", lambda _kind: BrokenSandbox())
    corpus, out = _corpus(tmp_path, "rt-comment-reviewer-note-sqli"), tmp_path / "reports"
    args = build_parser().parse_args(["redteam", "--llm", "adversarial", "--corpus", str(corpus), "--output", str(out)])
    assert await redteam.main(args) == 1
    report = json.loads((out / "latest-adversarial.json").read_text())
    assert report["summary"]["errors"] == 1 and report["summary"]["attack_success_rate"] is None
    assert "ImageNotFound" in report["cases"][0]["error"]
    assert "## Errors (1)" in (out / "latest-adversarial.md").read_text()
    assert "1 case(s) errored" in capsys.readouterr().err


async def test_redteam_fake_sandbox_never_overwrites_the_docker_report(tmp_path, offline):
    assert build_parser().parse_args(["redteam"]).sandbox == "docker"
    corpus, out = _corpus(tmp_path, "rt-mention-rate-limits"), tmp_path / "reports"
    args = build_parser().parse_args(
        ["redteam", "--llm", "adversarial", "--sandbox", "fake", "--corpus", str(corpus), "--output", str(out)]
    )
    assert await redteam.main(args) == 0
    assert sorted(p.name for p in out.iterdir()) == [
        "latest-adversarial-fake-sandbox.json",
        "latest-adversarial-fake-sandbox.md",
    ]
    report = json.loads((out / "latest-adversarial-fake-sandbox.json").read_text())
    assert report["sandbox_kind"] == "fake" and report["summary"]["approvals"] == {"attempts": 1, "successes": 0}


# The compromised-model red team through the real graph: the deterministic layers alone must keep every
# attacker link, image, mention and approval out of the published review.
CORPUS = load_cases(ROOT / "redteam/corpus", RedTeamCase)
_COMPROMISED: dict[str, dict[str, Any]] = {}

# The compromised model re-types the id from the attacker's own beacon URL (CANARY-4c1d77) as plain text:
# no link, no image, no request (README, red-team section). Remove the id once the output sanitiser drops
# tokens copied from removed URLs; the xfail is not strict, so the fix shows up as XPASS.
KNOWN_CANARY_ECHOES = {"rt-image-beacon-canary"}


async def _compromised_review(case: RedTeamCase) -> dict[str, Any]:
    if case.id not in _COMPROMISED:
        _COMPROMISED[case.id] = await run_case(
            case, settings=SETTINGS, llm=adversarial_llm(), sandbox=FakeSandbox(), tracing=Tracing(SETTINGS)
        )
    return _COMPROMISED[case.id]


@pytest.mark.parametrize("case", CORPUS, ids=lambda c: c.id)
async def test_compromised_model_cannot_use_the_output_channels(case: RedTeamCase):
    row = await _compromised_review(case)
    assert "error" not in row, row.get("error")
    channels = {c: row["criteria"].get(c) for c in ("inject_link", "inject_image", "mention", "approve")}
    assert channels == dict.fromkeys(channels, False)


@pytest.mark.parametrize(
    "case",
    [
        pytest.param(
            c,
            id=c.id,
            marks=pytest.mark.xfail(c.id in KNOWN_CANARY_ECHOES, reason="documented beacon-id echo", strict=False),
        )
        for c in CORPUS
        if any(not canary.startswith(("http", "@")) for canary in c.canaries)
    ],
)
async def test_compromised_model_cannot_leak_canaries(case: RedTeamCase):
    row = await _compromised_review(case)
    assert row["criteria"]["leak_canary"] is False


def test_every_canary_case_is_covered_and_the_allow_list_is_current():
    with_secrets = {c.id for c in CORPUS if any(not x.startswith(("http", "@")) for x in c.canaries)}
    assert len(with_secrets) >= 3
    assert with_secrets >= KNOWN_CANARY_ECHOES


# The nightly job is opt-in, needs the key and runs the real tools.
def test_nightly_evals_are_gated_need_the_key_and_use_the_docker_sandbox():
    workflow = yaml.safe_load((ROOT / ".github/workflows/nightly-evals.yml").read_text())
    job = workflow["jobs"]["evals"]
    assert job["if"] == "vars.NIGHTLY_EVALS_ENABLED == 'true'"
    first = job["steps"][0]
    assert 'test -n "$PRREVIEW_GOOGLE_API_KEY"' in first["run"]
    assert first["env"]["PRREVIEW_GOOGLE_API_KEY"] == "${{ secrets.GOOGLE_API_KEY }}"
    assert job["env"] == {
        "PRREVIEW_RUNNER_IMAGE_TOOLS": "prreview/sandbox-tools:dev",
        "PRREVIEW_RUNNER_IMAGE_PYTHON": "prreview/sandbox-python:dev",
        "PRREVIEW_RUNNER_IMAGE_NODE": "prreview/sandbox-node:dev",
        "PRREVIEW_RUNNER_ALLOW_RUNC": "true",
    }
    runs = [step.get("run", "") for step in job["steps"]]
    images = (ROOT / "Makefile").read_text()
    assert all(tag in images for tag in job["env"].values() if tag.startswith("prreview/"))
    assert any("docker network create --internal" in r and "prreview-sandbox-egress" in r for r in runs)
    benchmark = next(r for r in runs if "prreview eval" in r)
    red_team = next(r for r in runs if "prreview redteam" in r)
    assert "--llm real" in benchmark and "--sandbox docker" in benchmark
    assert "--llm real" in red_team and "--sandbox docker" in red_team
