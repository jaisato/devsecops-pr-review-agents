"""``prreview demo``: drive the GitHub simulator from a terminal (``make demo`` / ``make demo-approve``).

``open`` opens a dataset case as a pull request and waits until the app completes its check run;
``approve`` presses an action button of a check run awaiting approval as the simulated maintainer.
Exit codes: 0 done, 1 the run could not be completed, 2 an ``--expect-*`` check failed.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import time
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import httpx

DEFAULT_SIM_URL = "http://127.0.0.1:9000"
EXIT_OK, EXIT_FAILED, EXIT_UNEXPECTED = 0, 1, 2
APPROVAL_ACTIONS = ("publish", "publish_comment", "discard")
Out = Callable[[str], None]


class DemoError(RuntimeError):
    pass


def add_demo_arguments(parser: argparse.ArgumentParser) -> None:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--sim-url",
        default=os.environ.get("PRREVIEW_SIM_URL", DEFAULT_SIM_URL),
        help=f"GitHub simulator URL (default {DEFAULT_SIM_URL}, env PRREVIEW_SIM_URL)",
    )
    common.add_argument("--timeout", type=float, default=600.0, help="seconds to wait for the app (default 600)")
    common.add_argument("--poll", type=float, default=2.0, help=argparse.SUPPRESS)
    expect = argparse.ArgumentParser(add_help=False)
    expect.add_argument("--expect-findings", action="store_true", help="exit 2 unless the check run has annotations")
    expect.add_argument("--expect-conclusion", default=None, help="exit 2 unless the check run ends with it")

    sub = parser.add_subparsers(dest="demo_command", required=True)
    sub.add_parser("cases", parents=[common], help="list the cases that can be opened")
    p = sub.add_parser(
        "open", parents=[common, expect], help="open a case as a pull request and wait for the check run"
    )
    p.add_argument("case", help="case id, e.g. py-sqli-001 (see `prreview demo cases`)")
    p = sub.add_parser(
        "approve", parents=[common, expect], help="press an approval button on a check run awaiting approval"
    )
    p.add_argument("--pr", default=None, help="owner/repo#number (default: newest check run awaiting approval)")
    p.add_argument("--action", choices=APPROVAL_ACTIONS, default="publish")


def clean(value: Any, max_len: int = 160) -> str:
    """Published text is untrusted: no control characters (terminal escapes) reach the console."""
    text = "".join(ch if ch.isprintable() else " " for ch in str(value or ""))
    return text if len(text) <= max_len else text[: max_len - 3] + "..."


async def _call(client: httpx.AsyncClient, method: str, path: str, **kwargs: Any) -> Any:
    import httpx

    try:
        response = await client.request(method, path, **kwargs)
    except httpx.HTTPError as exc:
        raise DemoError(f"cannot reach the GitHub simulator at {client.base_url} ({exc.__class__.__name__})") from exc
    if response.status_code >= 400:
        try:
            message = response.json().get("message") or response.text
        except ValueError:
            message = response.text
        raise DemoError(f"{method} {path} failed with {response.status_code}: {clean(message, 300)}")
    return response.json()


def _delivery_line(event: str, delivery: dict[str, Any]) -> str:
    if delivery.get("status_code") is None:
        return f"Webhook {event} -> not delivered: {clean(delivery.get('outcome'), 200)}"
    return f"Webhook {event} -> HTTP {delivery['status_code']} {clean(delivery.get('outcome'), 200)}"


def _delivery_problem(delivery: dict[str, Any], expected: str, owner: str) -> str | None:
    if delivery.get("ok") and delivery.get("outcome") == expected:
        return None
    outcome = clean(delivery.get("outcome"), 300)
    if delivery.get("status_code") is None:
        return "the webhook could not be delivered; is the api running? Check `make dev-ps`."
    if delivery["status_code"] == 401:
        return (
            "the api rejected the webhook signature: PRREVIEW_GITHUB_WEBHOOK_SECRET differs between api and simulator."
        )
    if outcome == "not admitted":
        return (
            f"the app did not admit the review: PRREVIEW_BOOTSTRAP_ALLOWLIST must contain {owner!r}; "
            "also check the daily quota and the kill switch (`make dev-logs`)."
        )
    return f"unexpected answer from the api: HTTP {delivery['status_code']} {outcome!r} (expected {expected!r})."


def _latest_run(state: dict[str, Any], sha: str) -> dict[str, Any] | None:
    runs = [run for run in state["check_runs"] if run["head_sha"] == sha]
    return max(runs, key=lambda run: run["id"]) if runs else None


def _describe(run: dict[str, Any] | None) -> str:
    if run is None:
        return "waiting for the app to create its check run..."
    result = f" ({run['conclusion']})" if run["conclusion"] else ""
    return f"check run: {run['status']}{result} - {clean(run['output'].get('title'))}"


async def _wait(
    client: httpx.AsyncClient,
    path: str,
    pick: Callable[[dict[str, Any]], dict[str, Any] | None],
    done: Callable[[dict[str, Any]], bool],
    *,
    wait_s: float,
    poll: float,
    out: Out,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    deadline = time.monotonic() + wait_s
    last = ""
    while True:
        state = await _call(client, "GET", path)
        run = pick(state)
        line = _describe(run)
        if line != last:
            out(f"  {line}")
            last = line
        if run is not None and done(run):
            return state, run
        if time.monotonic() >= deadline:
            return state, None
        await asyncio.sleep(poll)


def _report(state: dict[str, Any], run: dict[str, Any], out: Out) -> None:
    pr = state["pull_request"]
    full_name = pr["base"]["repo"]["full_name"]
    out(f"Result for {full_name}#{pr['number']}")
    out(f"  check run    : {run['status']} / {run['conclusion']} - {clean(run['output'].get('title'))}")
    annotations = run.get("annotations", [])
    out(f"  annotations  : {len(annotations)}")
    for item in annotations[:8]:
        out(f"    - {clean(item.get('path'), 80)}:{item.get('start_line')} {clean(item.get('title'), 100)}")
    reviews = [r for r in state["reviews"] if r["commit_id"] == run["head_sha"]]
    if reviews:
        review = reviews[-1]
        out(
            f"  review       : {review['state']} by {clean(review['user']['login'], 60)} "
            f"with {len(review.get('comments', []))} inline comment(s)"
        )
    else:
        out("  review       : none published")
    out(f"  pull request : {state['html_url']}")
    if run.get("details_url"):
        out(f"  run details  : {clean(run['details_url'], 300)}")
    if run["conclusion"] == "action_required":
        out(
            "Awaiting maintainer approval (EU AI Act Art. 14): run `make demo-approve`, or press a button / "
            "comment `/ai-review approve` on the pull request page."
        )


def _expectations(args: argparse.Namespace, run: dict[str, Any], out: Out) -> int:
    if args.expect_conclusion and run["conclusion"] != args.expect_conclusion:
        out(f"Expected conclusion {args.expect_conclusion!r}, got {run['conclusion']!r}.")
        return EXIT_UNEXPECTED
    if args.expect_findings and not run.get("annotations"):
        out("Expected at least one finding (check run annotation), got none.")
        return EXIT_UNEXPECTED
    return EXIT_OK


async def list_cases(client: httpx.AsyncClient, out: Out) -> int:
    cases = await _call(client, "GET", "/_sim/cases")
    for case in cases:
        out(f"{case['id']:<40} {clean(case['summary'], 50):<50} {clean(case['title'], 70)}")
    out(f"{len(cases)} case(s); open one with: make demo CASE=<case>")
    return EXIT_OK


async def open_case(client: httpx.AsyncClient, args: argparse.Namespace, out: Out) -> int:
    created = await _call(client, "POST", "/_sim/pulls", json={"case": args.case})
    full_name, number, sha = created["repo"], created["number"], created["head_sha"]
    out(f"Opened {full_name}#{number} (head {sha[:7]}): {clean(created['title'])}")
    delivery = created["delivery"]
    out(_delivery_line("pull_request.opened", delivery))
    problem = _delivery_problem(delivery, "queued", full_name.split("/", 1)[0])
    if problem:
        out(f"Error: {problem}")
        return EXIT_FAILED
    out(f"Waiting for the review (timeout {args.timeout:.0f} s)...")
    state, run = await _wait(
        client,
        f"/_sim/pulls/{full_name}/{number}",
        lambda s: _latest_run(s, sha),
        lambda r: r["status"] == "completed",
        wait_s=args.timeout,
        poll=args.poll,
        out=out,
    )
    if run is None:
        out(f"Error: no completed check run after {args.timeout:.0f} s; see `make dev-logs` and {state['html_url']}")
        return EXIT_FAILED
    _report(state, run, out)
    return _expectations(args, run, out)


async def _awaiting_run(client: httpx.AsyncClient, pr: str | None) -> dict[str, Any]:
    if pr is None:
        runs = await _call(client, "GET", "/_sim/check-runs", params={"conclusion": "action_required"})
    else:
        full_name, _, number = pr.partition("#")
        if not number.isdigit() or full_name.count("/") != 1:
            raise DemoError(f"--pr must look like owner/repo#number, got {pr!r}")
        state = await _call(client, "GET", f"/_sim/pulls/{full_name}/{number}")
        runs = [r for r in state["check_runs"] if r["conclusion"] == "action_required"]
    runs = [r for r in runs if r.get("actions") and r.get("pull_requests")]
    if not runs:
        raise DemoError("no check run is awaiting approval (open a case with critical findings first)")
    return max(runs, key=lambda r: r["id"])


async def approve(client: httpx.AsyncClient, args: argparse.Namespace, out: Out) -> int:
    run = await _awaiting_run(client, args.pr)
    full_name, number = run["repository"], run["pull_requests"][-1]["number"]
    out(f"Pressing {args.action!r} on check run {run['id']} of {full_name}#{number} as the maintainer")
    pressed = await _call(client, "POST", f"/_sim/check-runs/{run['id']}/actions/{args.action}")
    delivery = pressed["delivery"]
    out(_delivery_line("check_run.requested_action", delivery))
    problem = _delivery_problem(delivery, "action dispatched", full_name.split("/", 1)[0])
    if problem:
        out(f"Error: {problem}")
        return EXIT_FAILED
    out(f"Waiting for the app to resume the review (timeout {args.timeout:.0f} s)...")
    state, final = await _wait(
        client,
        f"/_sim/pulls/{full_name}/{number}",
        lambda s: next((r for r in s["check_runs"] if r["id"] == run["id"]), None),
        lambda r: r["conclusion"] != "action_required",
        wait_s=args.timeout,
        poll=args.poll,
        out=out,
    )
    if final is None:
        out(f"Error: the check run was not updated within {args.timeout:.0f} s; see `make dev-logs`.")
        return EXIT_FAILED
    _report(state, final, out)
    return _expectations(args, final, out)


async def run_demo(args: argparse.Namespace, client: httpx.AsyncClient, out: Out = print) -> int:
    try:
        if args.demo_command == "cases":
            return await list_cases(client, out)
        if args.demo_command == "open":
            return await open_case(client, args, out)
        return await approve(client, args, out)
    except DemoError as exc:
        out(f"Error: {exc}")
        return EXIT_FAILED


def main(args: argparse.Namespace) -> int:
    import httpx

    async def run() -> int:
        async with httpx.AsyncClient(base_url=args.sim_url, timeout=60.0) as client:
            return await run_demo(args, client)

    return asyncio.run(run())
