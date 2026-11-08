"""load_context: dependency files are parsed whatever their size, and missing ones are disclosed."""

from __future__ import annotations

import json

from langgraph.runtime import Runtime

from prreview.domain.models import PullRequestRef
from prreview.github.fake import FakeGitHub
from prreview.graph.context import MemoryRecorder, ReviewContext
from prreview.graph.nodes.load_context import MAX_FILE_CHARS, load_context
from prreview.llm.client import ScriptedLLM


def _lockfile(extra_packages: int) -> str:
    packages = {"": {"name": "shop", "version": "1.0.0"}}
    packages.update({f"node_modules/pkg-{i}": {"version": "1.0.0"} for i in range(extra_packages)})
    packages["node_modules/lodash"] = {"version": "4.17.20"}
    return json.dumps({"name": "shop", "lockfileVersion": 3, "packages": packages}, indent=2)


async def _run(settings, head_lock: str | None):
    gh = FakeGitHub()
    gh.add_repo("acme", "shop", repo_id=42)
    base = {"app.js": "module.exports = 1;\n", "package-lock.json": _lockfile(0)}
    head = {"app.js": "module.exports = 2;\n"}
    if head_lock is not None:
        head["package-lock.json"] = head_lock
    gh.add_pull_request("acme", "shop", base_files=base, head_files=head, number=7)
    if head_lock is not None:
        original = gh.get_file_text

        async def unavailable_lockfile(owner: str, repo: str, path: str, ref: str) -> str | None:
            return None if path == "package-lock.json" and head_lock == "" else await original(owner, repo, path, ref)

        gh.get_file_text = unavailable_lockfile  # type: ignore[method-assign]
    seed = PullRequestRef(
        installation_id=1, repo_id=42, owner="acme", repo="shop", number=7, head_sha="", base_sha="", base_ref="main"
    )
    ctx = ReviewContext(settings=settings, github=gh, llm=ScriptedLLM({}), recorder=MemoryRecorder(), sandbox=None)
    return await load_context({"run_id": "run-sca", "pr": seed}, Runtime(context=ctx))  # type: ignore[arg-type]


async def test_lockfiles_over_the_prompt_limit_still_reach_dependency_analysis(settings):
    big = _lockfile(4000)
    assert len(big) > MAX_FILE_CHARS
    update = await _run(settings, big)
    assert update["dependency_files"]["package-lock.json"]["head"] == big
    assert not any("dependency analysis" in e for e in update.get("errors", []))


async def test_unavailable_dependency_files_are_reported_as_incomplete_sca(settings):
    update = await _run(settings, "")
    assert update["dependency_files"]["package-lock.json"]["head"] is None
    assert any("dependency analysis (OSV) incomplete" in e and "package-lock.json" in e for e in update["errors"])
