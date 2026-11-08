# ADR-0001: Python 3.12 end to end, agents as a cyclic LangGraph state machine

- Status: accepted (2026-11-07)

## Context
The reviewer combines deterministic tools (tree-sitter, Bandit, Opengrep, Gitleaks), LLM agents and a sandbox
with a repair loop, parallel work and a human pause that can last days. The source brief mixed Octokit (JS)
with Bandit/pytest (Python).

## Decision
Python 3.12 for every component. The workflow is a LangGraph `StateGraph` with typed state and reducers
(shared key-value scratchpad), `Send` fan-out for per-file-group security reviews, a bounded test-repair cycle,
`interrupt()` for human approval and Postgres checkpoints. Dependencies (GitHub, LLM, sandbox, recorder) are
injected through `Runtime[ReviewContext]`, so no client or credential is ever written to a checkpoint.

## Alternatives
- LangGraph.js + Probot: closer to the brief, but splits the codebase across languages for no functional gain.
- CrewAI/AutoGen-style conversational agents: less control over side effects, harder to make deterministic.
- Plain asyncio: durable pause/resume, retries and tracing would have to be rebuilt.

## Consequences
- Durable execution and time-travel debugging come for free; a resumed run re-executes the interrupted node,
  so nodes with side effects are written to be idempotent (`request_approval`).
- The graph is testable offline with `ScriptedLLM`, `FakeGitHub` and `FakeSandbox` (`tests/e2e`).
