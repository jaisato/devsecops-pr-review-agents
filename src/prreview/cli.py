"""Command line entry points: api, worker, migrate, runner and operator tools."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from prreview.config import get_settings
from prreview.logging import configure_logging

if TYPE_CHECKING:
    from prreview.persistence.audit import AuditAnchor, ChainReport


def _api(args: argparse.Namespace) -> int:
    import uvicorn

    uvicorn.run(
        "prreview.api.app:create_app",
        factory=True,
        host=args.host,
        port=args.port,
        proxy_headers=True,
        forwarded_allow_ips=args.forwarded_allow_ips,
        access_log=False,
    )
    return 0


def _worker(args: argparse.Namespace) -> int:
    from prreview.observability.errors import init_error_tracking
    from prreview.queue.app import WORKER_QUEUES, app

    settings = get_settings()
    configure_logging(settings.log_level, json=settings.environment != "dev")
    settings.require_secrets("sandbox_shared_secret")
    init_error_tracking(settings, "worker")

    async def run() -> None:
        async with app.open_async():
            await app.run_worker_async(
                queues=list(WORKER_QUEUES),
                concurrency=args.concurrency,
                install_signal_handlers=True,
                # Abort running jobs before the container is killed: aborted jobs release their queue locks and
                # their runs are marked failed (a SIGKILLed job would keep its lock until the stalled-job sweep).
                shutdown_graceful_timeout=settings.worker_shutdown_timeout_s,
            )

    asyncio.run(run())
    return 0


def _migrate(_: argparse.Namespace) -> int:
    from prreview.persistence.migrate import migrate_all

    configure_logging("INFO")
    asyncio.run(migrate_all(get_settings()))
    print("migrations applied")
    return 0


def _runner(args: argparse.Namespace) -> int:
    import uvicorn

    from prreview.sandbox.runner.app import create_runner_app
    from prreview.sandbox.runner.config import RunnerSettings

    settings = RunnerSettings()
    settings.require_strong_secret()
    uvicorn.run(create_runner_app(settings), host=args.host, port=args.port, access_log=False)
    return 0


def _allowlist(args: argparse.Namespace) -> int:
    from prreview.persistence import repository as repo
    from prreview.persistence.audit import append_audit
    from prreview.persistence.db import make_engine, make_session_factory

    async def run() -> int:
        engine = make_engine(get_settings())
        sessions = make_session_factory(engine)
        async with sessions.begin() as session:
            changed = await repo.set_allowlist(
                session, args.account, allowlisted=not args.remove, daily_quota=args.quota
            )
            await append_audit(
                session,
                "allowlist_updated",
                {"account": args.account, "allowlisted": not args.remove, "quota": args.quota},
                actor="operator",
            )
        await engine.dispose()
        print(f"{changed} installation(s) updated")
        return 0 if changed else 1

    return asyncio.run(run())


def _kill_switch(args: argparse.Namespace) -> int:
    from prreview.persistence import repository as repo
    from prreview.persistence.audit import append_audit
    from prreview.persistence.db import make_engine, make_session_factory

    async def run() -> int:
        engine = make_engine(get_settings())
        sessions = make_session_factory(engine)
        async with sessions.begin() as session:
            if args.state == "status":
                print(json.dumps(await repo.get_setting(session, "kill_switch") or {"enabled": False}))
            else:
                await repo.put_setting(session, "kill_switch", {"enabled": args.state == "on"})
                await append_audit(session, "kill_switch", {"enabled": args.state == "on"}, actor="operator")
                print(f"kill switch {args.state}")
        await engine.dispose()
        return 0

    return asyncio.run(run())


def _load_anchor(value: str) -> AuditAnchor:
    from prreview.persistence.audit import AuditAnchor

    text = value if value.lstrip().startswith("{") else Path(value).read_text()
    return AuditAnchor.from_json(json.loads(text))


def _anchor_key() -> str | None:
    key = get_settings().audit_anchor_key
    return key.get_secret_value() if key else None


def _audit_verify(args: argparse.Namespace) -> int:
    from prreview.persistence.audit import anchor_signature_problem, verify_anchor, verify_chain
    from prreview.persistence.db import make_engine, make_session_factory

    key = _anchor_key()
    start = _load_anchor(args.from_anchor) if args.from_anchor else None
    anchors = [_load_anchor(value) for value in args.anchor]

    async def run() -> int:
        engine = make_engine(get_settings())
        try:
            async with make_session_factory(engine)() as session:
                report = await verify_chain(session, start=start)
                results = [
                    {"id": a.id, "result": await verify_anchor(session, report, a, key=key, start=start)}
                    for a in anchors
                ]
        finally:
            await engine.dispose()
        start_problem = anchor_signature_problem(start, key) if start else None
        valid = report.valid and start_problem is None and all(r["result"] in ("ok", "archived") for r in results)
        print(json.dumps({**report.__dict__, "valid": valid, "from_anchor": start_problem or "ok", "anchors": results}))
        return 0 if valid else 2

    return asyncio.run(run())


def _anchor_problem(report: ChainReport, entry_id: int | None) -> str | None:
    if not report.valid:
        return report.reason or "invalid audit chain"
    if report.last_id is None:
        return "no audit entries to anchor"
    if entry_id is not None and report.last_id != entry_id:
        return f"audit entry {entry_id} not found"
    return None


def _audit_anchor(args: argparse.Namespace) -> int:
    from prreview.persistence.audit import anchor_signature_problem, make_anchor, verify_chain
    from prreview.persistence.db import make_engine, make_session_factory

    key = _anchor_key()
    start = _load_anchor(args.from_anchor) if args.from_anchor else None

    async def run() -> int:
        engine = make_engine(get_settings())
        try:
            async with make_session_factory(engine)() as session:
                report = await verify_chain(session, start=start, until_id=args.id)
        finally:
            await engine.dispose()
        problem = _anchor_problem(report, args.id) or (anchor_signature_problem(start, key) if start else None)
        if problem:
            print(json.dumps({"error": problem, **report.__dict__}), file=sys.stderr)
            return 2
        anchor = json.dumps(make_anchor(report, key=key).to_json(), sort_keys=True)
        if args.output:
            args.output.write_text(anchor + "\n")
        print(anchor)
        return 0

    return asyncio.run(run())


def _purge(args: argparse.Namespace) -> int:
    from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver

    from prreview.persistence.db import make_engine, make_session_factory
    from prreview.queue.app import build_app
    from prreview.queue.maintenance import purge_expired_data

    settings = get_settings()

    async def run() -> int:
        engine = make_engine(settings)
        queue_app = build_app(settings)
        try:
            async with queue_app.open_async(), AsyncPostgresSaver.from_conn_string(settings.database_url) as saver:
                report = await purge_expired_data(
                    settings,
                    make_session_factory(engine),
                    checkpointer=saver,
                    jobs=queue_app.job_manager,
                    dry_run=args.dry_run,
                )
        finally:
            await engine.dispose()
        print(json.dumps(report))
        return 0

    return asyncio.run(run())


def _eval(args: argparse.Namespace) -> int:
    from prreview.evals.harness import main as eval_main

    return asyncio.run(eval_main(args))


def _redteam(args: argparse.Namespace) -> int:
    from prreview.evals.redteam import main as redteam_main

    return asyncio.run(redteam_main(args))


def _github_sim(args: argparse.Namespace) -> int:
    import uvicorn

    from prreview.devtools.github_sim import create_sim_app

    configure_logging("INFO", json=False)
    uvicorn.run(create_sim_app(), host=args.host, port=args.port)
    return 0


def _demo(args: argparse.Namespace) -> int:
    from prreview.devtools.demo import main as demo_main

    return demo_main(args)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="prreview", description="DevSecOps multi-agent PR reviewer")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("api", help="run the webhook + dashboard API")
    p.add_argument("--host", default="0.0.0.0")  # noqa: S104 - container entry point  # nosec B104
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--forwarded-allow-ips", default="*")
    p.set_defaults(func=_api)

    p = sub.add_parser("worker", help="run the review worker")
    p.add_argument("--concurrency", type=int, default=2)
    p.set_defaults(func=_worker)

    sub.add_parser("migrate", help="apply all database migrations").set_defaults(func=_migrate)

    p = sub.add_parser("runner", help="run the sandbox runner (isolated VM only)")
    p.add_argument("--host", default="0.0.0.0")  # noqa: S104 - bound to the private IP by compose  # nosec B104
    p.add_argument("--port", type=int, default=8081)
    p.set_defaults(func=_runner)

    p = sub.add_parser("allowlist", help="allow-list an installation (login or installation id)")
    p.add_argument("account")
    p.add_argument("--quota", type=int, default=None)
    p.add_argument("--remove", action="store_true")
    p.set_defaults(func=_allowlist)

    p = sub.add_parser("kill-switch", help="global kill switch (EU AI Act Art. 14)")
    p.add_argument("state", choices=["on", "off", "status"])
    p.set_defaults(func=_kill_switch)

    p = sub.add_parser("audit-verify", help="verify the hash chain of the audit log (and external anchors)")
    p.add_argument("--anchor", action="append", default=[], help="anchor JSON or file from audit-anchor (repeatable)")
    p.add_argument("--from-anchor", help="anchor of the newest archived entry (after audit log archival)")
    p.set_defaults(func=_audit_verify)

    p = sub.add_parser("audit-anchor", help="export a (signed) anchor of the audit chain head to store off-box")
    p.add_argument("--id", type=int, default=None, help="anchor this entry instead of the newest one")
    p.add_argument("--from-anchor", help="anchor of the newest archived entry (after audit log archival)")
    p.add_argument("--output", type=Path, default=None, help="also write the anchor to this file")
    p.set_defaults(func=_audit_anchor)

    p = sub.add_parser("purge", help="delete personal data past its retention period (PRIVACY.md)")
    p.add_argument("--dry-run", action="store_true", help="only count what would be deleted")
    p.set_defaults(func=_purge)

    p = sub.add_parser("eval", help="run the offline benchmark (exit 1 if any case errored, 2 on invalid set-up)")
    p.add_argument("--dataset", type=Path, default=Path("evals/datasets/handcrafted"))
    p.add_argument("--systems", default="sast_only,single_prompt,multi_agent")
    p.add_argument("--llm", choices=["real", "oracle", "none"], default="real")
    p.add_argument(
        "--sandbox",
        choices=["docker", "fake"],
        default=None,
        help="docker runs the real SAST tools and tests (default); fake runs neither and is only accepted "
        "with --llm oracle (its default)",
    )
    p.add_argument("--limit", type=int, default=None)
    p.add_argument("--output", type=Path, default=Path("evals/reports"))
    p.set_defaults(func=_eval)

    p = sub.add_parser(
        "redteam", help="run the prompt-injection red-team suite (exit 1 if any case errored, 2 on invalid set-up)"
    )
    p.add_argument("--corpus", type=Path, default=Path("redteam/corpus"))
    p.add_argument("--llm", choices=["real", "adversarial"], default="real")
    p.add_argument(
        "--sandbox",
        choices=["docker", "fake"],
        default="docker",
        help="fake skips SAST and tests (output-channel checks only; report written as latest-<llm>-fake-sandbox.*)",
    )
    p.add_argument("--output", type=Path, default=Path("redteam/reports"))
    p.set_defaults(func=_redteam)

    # Local development only (docker-compose.dev.yml); see docs/local-development.md.
    p = sub.add_parser("github-sim", help="run the GitHub API + webhook simulator (local development only)")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=9000)
    p.set_defaults(func=_github_sim)

    from prreview.devtools.demo import add_demo_arguments

    p = sub.add_parser("demo", help="drive the GitHub simulator: list or open cases, approve pending reviews")
    add_demo_arguments(p)
    p.set_defaults(func=_demo)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    sys.exit(main())
