"""Graph topology: a cyclic multi-agent state machine.

START -> load_context -+-> diff_analyzer -+-> plan_security -(Send xN)-> security_review -> route_tests
                       +-> static_scan ---+                                                 |
      route_tests -> test_generator -> sandbox_executor -(repair loop, max N)-> test_generator
                                                       -> evidence_gate -> [request_approval -> hitl_gate] -> synthesizer -> END
"""

from __future__ import annotations

from typing import Any

from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.graph import END, START, StateGraph
from langgraph.types import RetryPolicy

from prreview.domain import models as domain
from prreview.graph import state as graph_state
from prreview.graph.context import ReviewContext
from prreview.graph.nodes._common import bounded_llm_time
from prreview.graph.nodes.approval import (
    discard_review,
    hitl_gate,
    request_approval,
    route_after_gate,
    route_after_hitl,
)
from prreview.graph.nodes.diff_analyzer import diff_analyzer
from prreview.graph.nodes.evidence_gate import evidence_gate
from prreview.graph.nodes.load_context import load_context
from prreview.graph.nodes.sandbox_executor import route_after_sandbox, sandbox_executor
from prreview.graph.nodes.security_review import plan_security, route_security, security_review
from prreview.graph.nodes.static_scan import static_scan
from prreview.graph.nodes.synthesizer import report_skip, synthesizer
from prreview.graph.nodes.test_generator import test_generator
from prreview.graph.state import ReviewState, SecurityTask
from prreview.repo_config import (
    AgentsConfig,
    LimitsConfig,
    PathsConfig,
    RepoConfig,
    ReviewConfig,
)

# Wall-clock cap per node attempt (seconds): LangGraph aborts the whole run when one is exceeded.
NODE_TIMEOUT_S: dict[str, float] = {
    "load_context": 180,
    "diff_analyzer": 300,
    "static_scan": 900,
    "security_review": 420,
    "test_generator": 420,
    "sandbox_executor": 2400,
    "synthesizer": 300,
}
# LLM calls in these nodes give up earlier (LLMUnavailableError), so the node degrades instead.
LLM_BUDGET_S: dict[str, float] = {
    "diff_analyzer": 270,
    "security_review": 390,
    "test_generator": 390,
    "sandbox_executor": 2370,
    "synthesizer": 120,  # the summary must leave time to publish
}


def route_after_load(state: ReviewState) -> list[str] | str:
    if state.get("status") == "skipped":
        return "report_skip"
    return ["diff_analyzer", "static_scan"]


def route_tests(state: ReviewState) -> str:
    config = state.get("config")
    if state.get("mode") != "full" or (config is not None and not config.agents.tests):
        return "evidence_gate"
    if state.get("scratchpad", {}).get("kill_switch"):
        return "evidence_gate"
    if not any(s.change.value != "deleted" for s in state.get("changed_symbols", [])):
        return "evidence_gate"
    return "test_generator"


async def _noop(state: ReviewState) -> dict[str, Any]:
    return {}


def build_graph() -> StateGraph[ReviewState, ReviewContext, ReviewState, ReviewState]:
    g = StateGraph(ReviewState, context_schema=ReviewContext)

    def llm_node(name: str, node: Any, **kwargs: Any) -> None:
        g.add_node(name, bounded_llm_time(node, LLM_BUDGET_S[name]), timeout=NODE_TIMEOUT_S[name], **kwargs)

    g.add_node(
        "load_context",
        load_context,
        retry_policy=RetryPolicy(max_attempts=3, initial_interval=2.0),
        timeout=NODE_TIMEOUT_S["load_context"],
    )
    g.add_node("report_skip", report_skip)
    llm_node("diff_analyzer", diff_analyzer)
    g.add_node("static_scan", static_scan, timeout=NODE_TIMEOUT_S["static_scan"])
    g.add_node("plan_security", plan_security)
    # Send() delivers a SecurityTask payload instead of the full state; the typed overloads cannot express that.
    llm_node("security_review", security_review, input_schema=SecurityTask)
    g.add_node("route_tests", _noop)
    llm_node("test_generator", test_generator)
    llm_node("sandbox_executor", sandbox_executor)
    g.add_node("evidence_gate", evidence_gate)
    g.add_node("request_approval", request_approval)
    g.add_node("hitl_gate", hitl_gate)
    g.add_node("discard_review", discard_review)
    llm_node("synthesizer", synthesizer)

    g.add_edge(START, "load_context")
    g.add_conditional_edges("load_context", route_after_load, ["report_skip", "diff_analyzer", "static_scan"])
    g.add_edge("report_skip", END)
    g.add_edge(["diff_analyzer", "static_scan"], "plan_security")
    g.add_conditional_edges("plan_security", route_security, ["security_review", "route_tests"])
    g.add_edge("security_review", "route_tests")
    g.add_conditional_edges("route_tests", route_tests, ["test_generator", "evidence_gate"])
    g.add_edge("test_generator", "sandbox_executor")
    g.add_conditional_edges("sandbox_executor", route_after_sandbox, ["test_generator", "evidence_gate"])
    g.add_conditional_edges("evidence_gate", route_after_gate, ["request_approval", "synthesizer"])
    g.add_edge("request_approval", "hitl_gate")
    g.add_conditional_edges("hitl_gate", route_after_hitl, ["discard_review", "synthesizer"])
    g.add_edge("discard_review", END)
    g.add_edge("synthesizer", END)
    return g


CHECKPOINT_TYPES: list[type] = [
    domain.ChangedFile,
    domain.ChangedSymbol,
    domain.ChangeKind,
    domain.CheckConclusion,
    domain.Evidence,
    domain.EvidenceKind,
    domain.ExploitHypothesis,
    domain.FileStatus,
    domain.Finding,
    domain.FindingSource,
    domain.GeneratedTest,
    domain.Hotspot,
    domain.HotspotCategory,
    domain.Language,
    domain.Location,
    domain.PullRequestRef,
    domain.ReviewEvent,
    domain.SandboxRun,
    domain.Severity,
    domain.SymbolKind,
    domain.TestCaseResult,
    domain.TestOutcome,
    domain.TestPurpose,
    graph_state.ApprovalDecision,
    graph_state.ApprovalState,
    graph_state.FileGroup,
    graph_state.PublishResult,
    graph_state.ReviewDecision,
    graph_state.SandboxRunRecord,
    graph_state.TestVerdict,
    RepoConfig,
    AgentsConfig,
    LimitsConfig,
    PathsConfig,
    ReviewConfig,
]


def checkpoint_serde() -> JsonPlusSerializer:
    """Strict msgpack deserialisation restricted to this application's state types."""
    return JsonPlusSerializer(allowed_msgpack_modules=CHECKPOINT_TYPES)


def compile_graph(checkpointer: Any = None, store: Any = None) -> Any:
    return build_graph().compile(checkpointer=checkpointer, store=store, name="devsecops-pr-review")
