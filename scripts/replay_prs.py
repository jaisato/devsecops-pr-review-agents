"""Replay real pull requests (or reversed CVE fixes) into a demo organisation fork.

GitHub Apps can only be installed with the repository owner's consent, so the public demo
uses forks owned by a demo organisation. This script recreates historical PRs there:

* ``pr``  mode: base branch at the upstream PR's base commit, head branch at its head commit.
* ``cve`` mode: base branch at the FIX commit, head branch at a new commit whose tree is the
  fix's parent - i.e. a PR that re-introduces the vulnerability (ground truth for the demo).

Usage (token of a demo-org maintainer, never the app's key):
    GH_TOKEN=... uv run python scripts/replay_prs.py --fork demo-org/flask --upstream pallets/flask pr 5000 5001 --dry-run
    GH_TOKEN=... uv run python scripts/replay_prs.py --fork demo-org/x --upstream owner/x cve <fix-sha> --dry-run
"""

from __future__ import annotations

import argparse
import os
import sys
from dataclasses import dataclass
from typing import Any

import httpx

API = "https://api.github.com"


@dataclass(frozen=True)
class Action:
    kind: str  # create_ref | create_commit | open_pr
    detail: dict[str, Any]


def plan_pr_replay(fork: str, upstream: str, pr: dict[str, Any]) -> list[Action]:
    number = pr["number"]
    base_branch, head_branch = f"replay/base-{number}", f"replay/pr-{number}"
    return [
        Action("create_ref", {"repo": fork, "ref": f"refs/heads/{base_branch}", "sha": pr["base"]["sha"]}),
        Action("create_ref", {"repo": fork, "ref": f"refs/heads/{head_branch}", "sha": pr["head"]["sha"]}),
        Action(
            "open_pr",
            {
                "repo": fork,
                "title": f"[replay] {pr['title']}"[:240],
                "head": head_branch,
                "base": base_branch,
                "body": f"Replay of {upstream}#{number} for the DevSecOps reviewer demo. Original: {pr['html_url']}",
            },
        ),
    ]


def plan_cve_replay(fork: str, upstream: str, fix: dict[str, Any]) -> list[Action]:
    sha = fix["sha"]
    parent = fix["parents"][0]["sha"]
    short = sha[:10]
    return [
        Action("create_ref", {"repo": fork, "ref": f"refs/heads/replay/fixed-{short}", "sha": sha}),
        Action(
            "create_commit",
            {
                "repo": fork,
                "message": f"Revert security fix {short} (vulnerability re-introduced for evaluation)",
                "tree_of": parent,
                "parent": sha,
                "ref": f"refs/heads/replay/vulnerable-{short}",
            },
        ),
        Action(
            "open_pr",
            {
                "repo": fork,
                "title": f"[replay] Re-introduce the vulnerability fixed by {short}",
                "head": f"replay/vulnerable-{short}",
                "base": f"replay/fixed-{short}",
                "body": f"Reversed security fix {upstream}@{sha} (ground truth: the reviewer should flag this PR).",
            },
        ),
    ]


def execute(client: httpx.Client, actions: list[Action]) -> None:
    for action in actions:
        d = action.detail
        if action.kind == "create_ref":
            client.post(f"/repos/{d['repo']}/git/refs", json={"ref": d["ref"], "sha": d["sha"]}).raise_for_status()
        elif action.kind == "create_commit":
            tree = client.get(f"/repos/{d['repo']}/git/commits/{d['tree_of']}").raise_for_status().json()["tree"]["sha"]
            commit = (
                client.post(
                    f"/repos/{d['repo']}/git/commits",
                    json={"message": d["message"], "tree": tree, "parents": [d["parent"]]},
                )
                .raise_for_status()
                .json()
            )
            client.post(f"/repos/{d['repo']}/git/refs", json={"ref": d["ref"], "sha": commit["sha"]}).raise_for_status()
        elif action.kind == "open_pr":
            payload = {k: d[k] for k in ("title", "head", "base", "body")}
            client.post(f"/repos/{d['repo']}/pulls", json=payload).raise_for_status()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fork", required=True, help="demo-org/repo (must be a fork of --upstream)")
    parser.add_argument("--upstream", required=True, help="owner/repo")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("mode", choices=["pr", "cve"])
    parser.add_argument("items", nargs="+", help="PR numbers (pr mode) or fix commit SHAs (cve mode)")
    args = parser.parse_args(argv)
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        print("GH_TOKEN is required", file=sys.stderr)
        return 2
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    with httpx.Client(base_url=API, headers=headers, timeout=30) as client:
        for item in args.items:
            if args.mode == "pr":
                data = client.get(f"/repos/{args.upstream}/pulls/{int(item)}").raise_for_status().json()
                actions = plan_pr_replay(args.fork, args.upstream, data)
            else:
                data = client.get(f"/repos/{args.upstream}/commits/{item}").raise_for_status().json()
                actions = plan_cve_replay(args.fork, args.upstream, data)
            for action in actions:
                print(f"{'[dry-run] ' if args.dry_run else ''}{action.kind}: {action.detail}")
            if not args.dry_run:
                execute(client, actions)
    return 0


if __name__ == "__main__":
    sys.exit(main())
