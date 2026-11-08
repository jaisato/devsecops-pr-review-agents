"""Follow-up review fixes: deletion-only changes, dependency analysis limits and base-run validity."""

from __future__ import annotations

import json
from typing import Any

import httpx

from prreview.diff.parser import build_changed_file, parse_patch
from prreview.domain.models import PullRequestRef, SandboxRun
from prreview.graph.nodes.security_review import convert_finding, file_view, plan_groups, review_lines
from prreview.llm.schemas import LLMFinding
from prreview.repo_config import RepoConfig
from prreview.tools import osv
from prreview.tools.osv import Dependency, OSVClient, parse_dependencies

BASE = "def refund(user, order):\n    if not user.is_admin:\n        raise PermissionError\n    order.refund()\n"
HEAD = "def refund(user, order):\n    order.refund()\n"
PATCH = "@@ -1,4 +1,2 @@\n def refund(user, order):\n-    if not user.is_admin:\n-        raise PermissionError\n     order.refund()\n"


def _raw(line: int) -> LLMFinding:
    return LLMFinding.model_validate(
        {
            "path": "app/refunds.py",
            "line": line,
            "title": "Authorisation check removed",
            "category": "broken_access_control",
            "cwe": "CWE-862",
            "severity": "high",
            "confidence": 0.9,
            "description": "d",
            "exploit_scenario": "e",
            "remediation": "r",
            "testable": True,
        }
    )


def test_deletion_only_changes_are_anchored_next_to_the_removed_block():
    lines = parse_patch(PATCH)
    assert lines.added == [] and lines.removed == [2, 3]
    assert lines.deletion_anchors == [1, 2]
    assert lines.removed_text == {2: "    if not user.is_admin:", 3: "        raise PermissionError"}


def test_a_pull_request_that_only_removes_a_check_reaches_the_security_agent():
    raw = {"filename": "app/refunds.py", "status": "modified", "additions": 0, "deletions": 2, "patch": PATCH}
    changed, _ = build_changed_file(raw, RepoConfig())
    assert changed.added_lines == [] and review_lines(changed) == [1, 2]
    state: dict[str, Any] = {"changed_files": [changed], "head_contents": {"app/refunds.py": HEAD}}
    groups, skipped = plan_groups(state, max_groups=4)  # type: ignore[arg-type]
    assert [g.paths for g in groups] == [["app/refunds.py"]] and skipped == []

    file = {
        "path": "app/refunds.py",
        "language": "python",
        "content": HEAD,
        "added_lines": [],
        "anchor_lines": review_lines(changed),
        "removed": sorted(parse_patch(PATCH).removed_text.items()),
        "symbols": [],
    }
    view = file_view(file)
    assert "Removed by this pull request" in view and "-    2:     if not user.is_admin:" in view
    finding, reason = convert_finding(_raw(line=2), {"app/refunds.py": file}, {})
    assert reason is None and finding is not None and finding.location.start_line == 2


def test_unexpected_dependency_document_structures_are_unparseable_not_fatal():
    assert parse_dependencies("package-lock.json", "[]") == set()
    assert parse_dependencies("package.json", json.dumps(["lodash"])) == set()
    assert parse_dependencies("Pipfile.lock", json.dumps({"default": []})) == set()


async def test_osv_queries_every_changed_dependency_in_batches(monkeypatch):
    monkeypatch.setattr(osv, "BATCH_SIZE", 2)
    seen: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/querybatch"):
            queries = json.loads(request.content)["queries"]
            seen.append(len(queries))
            return httpx.Response(200, json={"results": [{} for _ in queries]})
        raise AssertionError(request.url)

    deps = {Dependency("npm", f"pkg-{i}", "1.0.0") for i in range(5)}
    await OSVClient(transport=httpx.MockTransport(handler)).scan({"package-lock.json": deps}, {})
    assert seen == [2, 2, 1]


async def test_static_scan_discloses_dependency_analysis_beyond_the_osv_limit(settings, monkeypatch):
    from langgraph.runtime import Runtime

    from prreview.graph.context import MemoryRecorder, ReviewContext
    from prreview.graph.nodes import static_scan as node
    from prreview.llm.client import ScriptedLLM

    class CountingOSV:
        async def scan(self, changes: dict[str, set[Dependency]], contents: dict[str, str]) -> list[Any]:
            return []

    monkeypatch.setattr(node, "MAX_PACKAGES", 2)
    lock = json.dumps({"packages": {f"node_modules/p{i}": {"version": "1.0.0"} for i in range(3)}})
    state: dict[str, Any] = {
        "run_id": "r",
        "pr": PullRequestRef(
            installation_id=1, repo_id=2, owner="acme", repo="shop", number=7, head_sha="", base_sha="", base_ref="main"
        ),
        "changed_files": [],
        "head_contents": {},
        "dependency_files": {"package-lock.json": {"base": None, "head": lock}},
    }
    ctx = ReviewContext(
        settings=settings, github=None, llm=ScriptedLLM({}), recorder=MemoryRecorder(), sandbox=None, osv=CountingOSV()
    )  # type: ignore[arg-type]
    update = await node.static_scan(state, Runtime(context=ctx))  # type: ignore[arg-type]
    assert any("checked the first 2 of 3 changed dependencies" in e for e in update["errors"])


async def test_a_base_run_that_timed_out_never_counts_as_passing(settings):
    from langgraph.checkpoint.memory import InMemorySaver
    from langgraph.store.memory import InMemoryStore

    from prreview.domain.models import PullRequestRef
    from prreview.graph.builder import checkpoint_serde, compile_graph
    from prreview.graph.context import MemoryRecorder, ReviewContext
    from prreview.graph.runner import run_review
    from prreview.observability.langfuse import Tracing
    from prreview.sandbox.fake import FakeSandbox
    from prreview.sandbox.protocol import TestRunSpec
    from tests.scenarios import BANDIT, poc_runner, sqli_github, sqli_llm

    def base_times_out(spec: TestRunSpec, archive: bytes) -> SandboxRun:
        run = poc_runner(spec, archive)
        # The base process wrote passing results, then the job timed out: not a successful execution.
        return run.model_copy(update={"timed_out": True}) if spec.snapshot == "base" else run

    from prreview.sandbox.protocol import ToolOutput

    sandbox = FakeSandbox(
        static_outputs={"bandit": ToolOutput(exit_code=1, stdout=json.dumps(BANDIT))}, test_runner=base_times_out
    )
    ctx = ReviewContext(
        settings=settings, github=sqli_github(), llm=sqli_llm(), recorder=MemoryRecorder(), sandbox=sandbox
    )
    graph = compile_graph(checkpointer=InMemorySaver(serde=checkpoint_serde()), store=InMemoryStore())
    pr = PullRequestRef(
        installation_id=1, repo_id=42, owner="acme", repo="shop", number=7, head_sha="", base_sha="", base_ref="main"
    )
    result = await run_review(graph, ctx, Tracing(settings), run_id="run-base-timeout", pr=pr)
    assert [c.snapshot for c in sandbox.test_calls] == ["head", "base"]
    kinds = {e.kind.value for f in result["final_findings"] for e in f.evidence}
    assert "poc_reproduced" not in kinds, "a timed-out base run is not discriminative evidence"


def test_npm_aliases_are_checked_under_the_real_package_name():
    lock_v3 = json.dumps({"packages": {"": {}, "node_modules/legacy-utils": {"name": "lodash", "version": "4.17.20"}}})
    assert parse_dependencies("package-lock.json", lock_v3) == {Dependency("npm", "lodash", "4.17.20")}
    lock_v1 = json.dumps({"dependencies": {"legacy-utils": {"version": "npm:@scope/lodash@4.17.20"}}})
    assert parse_dependencies("package-lock.json", lock_v1) == {Dependency("npm", "@scope/lodash", "4.17.20")}
