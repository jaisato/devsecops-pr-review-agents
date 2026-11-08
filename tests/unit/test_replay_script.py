from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("replay_prs", ROOT / "scripts/replay_prs.py")
assert spec and spec.loader
replay = importlib.util.module_from_spec(spec)
sys.modules["replay_prs"] = replay
spec.loader.exec_module(replay)


def test_pr_replay_plan():
    pr = {
        "number": 12,
        "title": "Add search",
        "html_url": "https://github.com/o/r/pull/12",
        "base": {"sha": "b" * 40},
        "head": {"sha": "h" * 40},
    }
    actions = replay.plan_pr_replay("demo/r", "o/r", pr)
    assert [a.kind for a in actions] == ["create_ref", "create_ref", "open_pr"]
    assert actions[2].detail["head"] == "replay/pr-12" and actions[2].detail["base"] == "replay/base-12"


def test_cve_replay_reverses_the_fix():
    fix = {"sha": "f" * 40, "parents": [{"sha": "p" * 40}]}
    create_ref, commit, pr = replay.plan_cve_replay("demo/r", "o/r", fix)
    assert create_ref.detail["sha"] == "f" * 40
    assert commit.detail["tree_of"] == "p" * 40 and commit.detail["parent"] == "f" * 40
    assert pr.detail["base"].startswith("replay/fixed-") and pr.detail["head"].startswith("replay/vulnerable-")


def test_github_app_manifest_is_least_privilege_and_points_to_webhook():
    spec_app = importlib.util.spec_from_file_location("create_github_app", ROOT / "scripts/create_github_app.py")
    assert spec_app and spec_app.loader
    module = importlib.util.module_from_spec(spec_app)
    sys.modules["create_github_app"] = module
    spec_app.loader.exec_module(module)
    manifest = module.build_manifest("https://review.example.eu/", 8765)
    assert manifest["hook_attributes"]["url"] == "https://review.example.eu/webhooks/github"
    assert manifest["default_permissions"] == {
        "contents": "read",
        "metadata": "read",
        "pull_requests": "write",
        "checks": "write",
        "issues": "read",
    }
    # ``repository`` (metadata: read) lets the app hide runs of repositories that turn private.
    assert set(manifest["default_events"]) == {"pull_request", "check_run", "issue_comment", "repository"}
    page = module.form_page(manifest, "state123", None)
    assert b"https://github.com/settings/apps/new?state=state123" in page and b"&quot;" in page
