"""End-to-end publication through the review graph with a FakeGitHub that rejects what GitHub rejects."""

from __future__ import annotations

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.store.memory import InMemoryStore

from prreview.domain.models import PullRequestRef
from prreview.github.fake import FakeGitHub
from prreview.graph.builder import checkpoint_serde, compile_graph
from prreview.graph.context import MemoryRecorder, ReviewContext
from prreview.graph.runner import interrupt_id, resume_review, run_review
from prreview.graph.state import ApprovalDecision
from prreview.llm.client import ScriptedLLM
from prreview.llm.schemas import DiffTriage, LLMFinding, ReviewSummary, SecurityReviewOutput
from prreview.observability.langfuse import Tracing
from tests.scenarios import HEAD, sqli_github, sqli_llm, sqli_sandbox

NO_TESTS = "version: 1\nagents:\n  tests: false\n"


async def _publish(settings, gh: FakeGitHub, llm, sandbox=None, *, repo_id: int = 42, number: int = 7) -> dict:
    ctx = ReviewContext(settings=settings, github=gh, llm=llm, recorder=MemoryRecorder(), sandbox=sandbox)
    graph = compile_graph(checkpointer=InMemorySaver(serde=checkpoint_serde()), store=InMemoryStore())
    pr = PullRequestRef(
        installation_id=1,
        repo_id=repo_id,
        owner="acme",
        repo="shop",
        number=number,
        head_sha="",
        base_sha="",
        base_ref="main",
    )
    result = await run_review(graph, ctx, Tracing(settings), run_id=f"run-{number}", pr=pr)
    if pending := interrupt_id(result):
        result = await resume_review(
            graph,
            ctx,
            Tracing(settings),
            run_id=f"run-{number}",
            pr=result["pr"],
            pending_interrupt_id=pending,
            decision=ApprovalDecision(action="publish", actor="maintainer"),
        )
    return result


async def test_secret_looking_names_cannot_corrupt_the_published_review(settings):
    """gh2: values the PR author assigns to "auth"/"signing"/"pwd" names are not secrets to censor."""
    gh = sqli_github()
    settings_py = 'auth_review_state = "REQUEST_CHANGES"\nsigning_target = "app/db.py"\npwd_hint = "injection"\n'
    gh.push("acme", "shop", 7, {**HEAD, "app/settings.py": settings_py, "README.md": "Faster lookups.\n"})
    result = await _publish(settings, gh, sqli_llm(), sqli_sandbox())

    assert result["status"] == "completed"
    assert len(gh.reviews) == 1, "the first create_review must not be rejected"
    review = gh.reviews[0]
    assert review["event"] == "REQUEST_CHANGES"
    assert [(c["path"], c["line"]) for c in review["comments"]] == [("app/db.py", 6)]
    assert "SQL injection" in review["body"]
    # gh3: files left out of the analysis are listed with the reason, in the review and the check run
    check = gh.check_runs[result["check_run_id"]]
    for text in (review["body"], check["output"]["summary"]):
        assert "Files not analysed" in text and "`README.md`: unsupported language" in text


async def test_finding_spanning_two_hunks_is_posted_on_its_first_line(settings):
    """gh12: GitHub rejects the whole review when start_line and line are in different hunks."""
    base = "".join(f"x{i} = {i}\n" for i in range(1, 41))
    head = base.replace("x5 = 5\n", "x5 = input()\n").replace("x35 = 35\n", "x35 = eval(x5)\n")
    gh = FakeGitHub()
    gh.add_repo("acme", "shop", repo_id=42)
    gh.add_pull_request(
        "acme",
        "shop",
        number=7,
        base_files={"app/svc.py": base, ".github/devsecops-review.yml": NO_TESTS},
        head_files={"app/svc.py": head, ".github/devsecops-review.yml": NO_TESTS},
    )
    finding = LLMFinding(
        path="app/svc.py",
        line=5,
        end_line=35,
        title="Code injection through eval",
        category="code_injection",
        cwe="CWE-95",
        severity="high",
        confidence=0.9,
        description="Input read on line 5 reaches eval on line 35.",
        exploit_scenario="__import__('os').system('id')",
        remediation="Do not evaluate user input.",
        suggested_fix="x35 = int(x5)",
        testable=False,
    )
    llm = ScriptedLLM(
        {
            "diff_triage": [DiffTriage(intent="Reads input.", security_relevant=True)],
            "security_review": [SecurityReviewOutput(findings=[finding])],
            "summary": [ReviewSummary(summary="Code injection.", highlights=[])],
        }
    )
    result = await _publish(settings, gh, llm)

    assert result["status"] == "completed"
    assert [(f.location.start_line, f.location.end_line) for f in result["final_findings"]] == [(5, 35)]
    assert len(gh.reviews) == 1, "the first create_review must not be rejected"
    [comment] = gh.reviews[0]["comments"]
    assert (comment["path"], comment["line"]) == ("app/svc.py", 5) and "start_line" not in comment
    assert "```suggestion" not in comment["body"]
