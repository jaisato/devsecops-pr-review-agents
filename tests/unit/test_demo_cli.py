"""``prreview demo``: the terminal client used by ``make demo`` and CI, against the in-process simulator."""

from __future__ import annotations

import argparse
from typing import Any

import httpx
import pytest

from prreview.cli import build_parser
from prreview.devtools import demo
from tests.sim_support import INSTALLATION_ID, OWNER, app_settings, github_clients, make_sim

ACTIONS = [
    {"label": "Publish review", "description": "Publish the review as proposed", "identifier": "publish"},
    {"label": "Discard", "description": "Do not publish this review", "identifier": "discard"},
]
FINDING = {
    "path": "app/customers.py",
    "start_line": 18,
    "end_line": 18,
    "annotation_level": "failure",
    "title": "[high] SQL injection \x1b[31m",
    "message": "f-string SQL",
}


def _args(*argv: str) -> argparse.Namespace:
    return build_parser().parse_args(["demo", *argv, "--poll", "0.01"])


@pytest.fixture
def stack(settings):
    """The simulator plus a fake app that reacts to webhooks through the real gateway."""
    app, control, receiver = make_sim()
    gateway = github_clients(app_settings(settings), app).for_installation(INSTALLATION_ID)
    lines: list[str] = []
    mode = {"critical": False, "react": True}

    async def react(event: str, payload: dict[str, Any]) -> None:
        if not mode["react"]:
            return
        repo = payload["repository"]["name"]
        if event == "pull_request":
            number, head = payload["number"], payload["pull_request"]["head"]["sha"]
            check_id = await gateway.create_check_run(
                OWNER,
                repo,
                {"name": "DevSecOps AI Review", "head_sha": head, "status": "in_progress", "details_url": "http://d/1"},
            )
            if mode["critical"]:
                update = {
                    "conclusion": "action_required",
                    "output": {"title": "Awaiting maintainer approval", "summary": "s"},
                    "actions": ACTIONS,
                }
            else:
                await gateway.create_review(OWNER, repo, number, {"commit_id": head, "event": "COMMENT", "body": "b"})
                update = {
                    "conclusion": "neutral",
                    "output": {"title": "1 finding(s) on the changed lines", "summary": "s", "annotations": [FINDING]},
                }
            await gateway.update_check_run(OWNER, repo, check_id, update)
        elif event == "check_run" and payload["action"] == "requested_action":
            run = payload["check_run"]
            number = run["pull_requests"][0]["number"]
            if payload["requested_action"]["identifier"] == "publish":
                await gateway.create_review(
                    OWNER,
                    repo,
                    number,
                    {
                        "commit_id": run["head_sha"],
                        "event": "REQUEST_CHANGES",
                        "body": "b",
                        "comments": [{"path": "app/customers.py", "line": 18, "body": "fix"}],
                    },
                )
            await gateway.update_check_run(
                OWNER,
                repo,
                run["id"],
                {
                    "conclusion": "failure",
                    "output": {"title": "1 finding(s) on the changed lines", "summary": "s", "annotations": [FINDING]},
                },
            )

    receiver.react = react
    return control, receiver, lines, mode


async def test_open_waits_for_the_check_run_and_reports_the_result(stack):
    control, receiver, lines, _ = stack
    args = _args("open", "py-sqli-001", "--expect-findings", "--expect-conclusion", "neutral")
    assert await demo.run_demo(args, control, lines.append) == demo.EXIT_OK
    text = "\n".join(lines)
    assert "Opened sim-org/py-sqli-001#1" in text and "HTTP 202 queued" in text
    assert "check run: completed (neutral) - 1 finding(s) on the changed lines" in text
    assert "annotations  : 1" in text and "app/customers.py:18 [high] SQL injection" in text
    assert "\x1b" not in text, "terminal escapes from published text are neutralised"
    assert "review       : COMMENTED by devsecops-pr-review[bot] with 0 inline comment(s)" in text
    assert "pull request : http://localhost:9000/sim-org/py-sqli-001/pull/1" in text
    assert "run details  : http://d/1" in text

    lines.clear()
    unexpected = _args("open", "py-sqli-001", "--expect-conclusion", "failure")
    assert await demo.run_demo(unexpected, control, lines.append) == demo.EXIT_UNEXPECTED
    assert "Expected conclusion 'failure', got 'neutral'." in lines


async def test_approval_flow_open_then_approve(stack):
    control, receiver, lines, mode = stack
    mode["critical"] = True
    opened = _args("open", "py-sqli-001", "--expect-conclusion", "action_required")
    assert await demo.run_demo(opened, control, lines.append) == demo.EXIT_OK
    assert any("Awaiting maintainer approval" in line and "make demo-approve" in line for line in lines)
    assert any(line == "  review       : none published" for line in lines)

    lines.clear()
    approve = _args("approve", "--expect-conclusion", "failure", "--expect-findings")
    assert await demo.run_demo(approve, control, lines.append) == demo.EXIT_OK
    text = "\n".join(lines)
    assert "Pressing 'publish' on check run" in text and "HTTP 202 action dispatched" in text
    assert "review       : CHANGES_REQUESTED by devsecops-pr-review[bot] with 1 inline comment(s)" in text

    lines.clear()
    assert await demo.run_demo(_args("approve"), control, lines.append) == demo.EXIT_FAILED
    assert lines == ["Error: no check run is awaiting approval (open a case with critical findings first)"]


async def test_approve_a_specific_pull_request_with_another_action(stack):
    control, receiver, lines, mode = stack
    mode["critical"] = True
    await control.post("/_sim/pulls", json={"case": "py-sqli-001"})
    args = _args("approve", "--pr", f"{OWNER}/py-sqli-001#1", "--action", "discard")
    assert await demo.run_demo(args, control, lines.append) == demo.EXIT_OK
    assert "  review       : none published" in lines
    assert await demo.run_demo(_args("approve", "--pr", "nonsense"), control, lines.append) == demo.EXIT_FAILED
    assert lines[-1] == "Error: --pr must look like owner/repo#number, got 'nonsense'"


@pytest.mark.parametrize(
    ("answer", "status", "error", "hint"),
    [
        ("not admitted", 202, None, "PRREVIEW_BOOTSTRAP_ALLOWLIST must contain 'sim-org'"),
        ("invalid signature", 401, None, "PRREVIEW_GITHUB_WEBHOOK_SECRET differs"),
        ("ignored", 500, None, "unexpected answer from the api: HTTP 500 'ignored'"),
        ("queued", 202, httpx.ConnectError("refused"), "the webhook could not be delivered"),
    ],
)
async def test_open_explains_why_the_app_did_not_queue_the_review(stack, answer, status, error, hint):
    control, receiver, lines, _ = stack
    receiver.answer, receiver.status, receiver.error = answer, status, error
    assert await demo.run_demo(_args("open", "py-sqli-001"), control, lines.append) == demo.EXIT_FAILED
    assert hint in lines[-1]
    if error is not None:
        assert lines[-2] == "Webhook pull_request.opened -> not delivered: ConnectError: refused"


async def test_timeouts_and_missing_findings_fail(stack):
    control, receiver, lines, mode = stack
    mode["react"] = False
    args = _args("open", "py-clean-001", "--timeout", "0.05")
    assert await demo.run_demo(args, control, lines.append) == demo.EXIT_FAILED
    assert "waiting for the app to create its check run" in lines[-2] and "no completed check run" in lines[-1]

    mode["react"] = True
    mode["critical"] = True
    await control.post("/_sim/pulls", json={"case": "py-sqli-001"})
    mode["react"] = False
    lines.clear()
    assert await demo.run_demo(_args("approve", "--timeout", "0.05"), control, lines.append) == demo.EXIT_FAILED
    assert "was not updated within" in lines[-1]


def test_expect_findings_without_annotations_fails():
    lines: list[str] = []
    args = _args("open", "py-clean-001", "--expect-findings")
    assert demo._expectations(args, {"conclusion": "success", "annotations": []}, lines.append) == demo.EXIT_UNEXPECTED
    assert lines == ["Expected at least one finding (check run annotation), got none."]
    assert demo._expectations(args, {"conclusion": "success", "annotations": [FINDING]}, lines.append) == demo.EXIT_OK


async def test_cases_and_unreachable_simulator(stack):
    control, receiver, lines, _ = stack
    assert await demo.run_demo(_args("cases"), control, lines.append) == demo.EXIT_OK
    assert any(line.startswith("py-sqli-001 ") for line in lines) and lines[-1].endswith("make demo CASE=<case>")

    lines.clear()
    assert await demo.run_demo(_args("open", "nope"), control, lines.append) == demo.EXIT_FAILED
    assert lines == ["Error: POST /_sim/pulls failed with 404: Unknown case 'nope'"]

    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    offline = httpx.AsyncClient(transport=httpx.MockTransport(refuse), base_url="http://127.0.0.1:9000")
    lines.clear()
    assert await demo.run_demo(_args("cases"), offline, lines.append) == demo.EXIT_FAILED
    assert lines == ["Error: cannot reach the GitHub simulator at http://127.0.0.1:9000 (ConnectError)"]

    def broken(request: httpx.Request) -> httpx.Response:
        return httpx.Response(502, text="Bad Gateway")

    proxy = httpx.AsyncClient(transport=httpx.MockTransport(broken), base_url="http://127.0.0.1:9000")
    lines.clear()
    assert await demo.run_demo(_args("cases"), proxy, lines.append) == demo.EXIT_FAILED
    assert lines == ["Error: GET /_sim/cases failed with 502: Bad Gateway"]


def test_main_uses_the_configured_simulator_url(capsys):
    from prreview.cli import main

    # Nothing listens on the discard port: the client reports the simulator as unreachable.
    assert main(["demo", "cases", "--sim-url", "http://127.0.0.1:9"]) == demo.EXIT_FAILED
    assert "cannot reach the GitHub simulator at http://127.0.0.1:9" in capsys.readouterr().out


async def test_approve_reports_a_rejected_button(stack):
    control, receiver, lines, mode = stack
    mode["critical"] = True
    await control.post("/_sim/pulls", json={"case": "py-sqli-001"})
    receiver.answer = "forbidden"
    assert await demo.run_demo(_args("approve"), control, lines.append) == demo.EXIT_FAILED
    assert lines[-1] == "Error: unexpected answer from the api: HTTP 202 'forbidden' (expected 'action dispatched')."


def test_report_without_details_url():
    lines: list[str] = []
    state = {
        "pull_request": {"number": 3, "base": {"repo": {"full_name": "o/r"}}},
        "reviews": [],
        "html_url": "http://localhost:9000/o/r/pull/3",
    }
    run = {"status": "completed", "conclusion": "success", "output": {"title": "ok"}, "head_sha": "h"}
    demo._report(state, run, lines.append)
    assert lines[0] == "Result for o/r#3" and not any("run details" in line for line in lines)


def test_cli_exposes_the_simulator_and_demo_commands(monkeypatch):
    parser = build_parser()
    sim = parser.parse_args(["github-sim", "--host", "0.0.0.0", "--port", "9001"])
    assert (sim.host, sim.port) == ("0.0.0.0", 9001)
    assert parser.parse_args(["github-sim"]).host == "127.0.0.1"
    opened = parser.parse_args(["demo", "open", "py-sqli-001", "--expect-findings", "--timeout", "30"])
    assert (opened.case, opened.expect_findings, opened.timeout) == ("py-sqli-001", True, 30.0)
    assert parser.parse_args(["demo", "approve", "--action", "publish_comment"]).action == "publish_comment"
    with pytest.raises(SystemExit):
        parser.parse_args(["demo", "approve", "--action", "merge"])
    monkeypatch.setenv("PRREVIEW_SIM_URL", "http://sim.example:9000")
    assert build_parser().parse_args(["demo", "cases"]).sim_url == "http://sim.example:9000"

    served: dict[str, Any] = {}
    monkeypatch.setattr("uvicorn.run", lambda app, **kwargs: served.update(app=app, **kwargs))
    assert sim.func(sim) == 0
    assert served["host"] == "0.0.0.0" and served["port"] == 9001
    assert served["app"].title.startswith("prreview GitHub simulator")


def test_clean_truncates_and_strips_control_characters():
    assert demo.clean("a\x1b[2Jb\nc") == "a [2Jb c"
    assert demo.clean("x" * 200, 10) == "xxxxxxx..."
    assert demo.clean(None) == ""
