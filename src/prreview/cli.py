"""Command line entry points: api, worker, migrate, runner and operator tools."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from prreview.config import get_settings
from prreview.logging import configure_logging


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
    from prreview.queue.app import CONTROL_QUEUE, REVIEW_QUEUE, app

    settings = get_settings()
    configure_logging(settings.log_level, json=settings.environment != "dev")
    init_error_tracking(settings, "worker")

    async def run() -> None:
        async with app.open_async():
            await app.run_worker_async(
                queues=[REVIEW_QUEUE, CONTROL_QUEUE], concurrency=args.concurrency, install_signal_handlers=True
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

    uvicorn.run(create_runner_app(), host=args.host, port=args.port, access_log=False)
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


def _audit_verify(_: argparse.Namespace) -> int:
    from prreview.persistence.audit import verify_chain
    from prreview.persistence.db import make_engine, make_session_factory

    async def run() -> int:
        engine = make_engine(get_settings())
        async with make_session_factory(engine)() as session:
            report = await verify_chain(session)
        await engine.dispose()
        print(json.dumps(report.__dict__))
        return 0 if report.valid else 2

    return asyncio.run(run())


def _eval(args: argparse.Namespace) -> int:
    from prreview.evals.harness import main as eval_main

    return asyncio.run(eval_main(args))


def _redteam(args: argparse.Namespace) -> int:
    from prreview.evals.redteam import main as redteam_main

    return asyncio.run(redteam_main(args))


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

    sub.add_parser("audit-verify", help="verify the hash chain of the audit log").set_defaults(func=_audit_verify)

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
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    sys.exit(main())
