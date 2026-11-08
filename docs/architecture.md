# Architecture

## Components

```mermaid
flowchart LR
  GH[GitHub<br/>webhooks + REST] -- "signed webhook (HMAC-SHA256)" --> API
  subgraph APP["VM app (Hetzner, Coolify + Traefik TLS)"]
    API["api (FastAPI)<br/>/webhooks/github · dashboard · healthz"]
    W["worker (Procrastinate)<br/>LangGraph agents"]
    PG[("PostgreSQL 16<br/>app tables · queue · checkpoints · store · audit log")]
    GT["GlitchTip (errors)"]
    BZ["Beszel hub (metrics)"]
    API -- "admit + enqueue" --> PG
    W -- "jobs, checkpoints, audit" --> PG
  end
  subgraph RUN["VM runner (no public ingress, no secrets)"]
    R["sandbox runner (FastAPI)"]
    D["Docker + gVisor (runsc)<br/>tools · python · node images"]
    SQ["egress proxy (Squid)<br/>PyPI / npm allow-list"]
    R --> D
    D -. "install phase only" .-> SQ
  end
  W -- "HMAC-signed job + tarball<br/>(private network 10.0.0.0/16)" --> R
  W -- "REST (installation token)" --> GH
  W -- "LLM calls" --> LLM["Gemini API / Vertex AI EU"]
  W -- "traces (masked)" --> LF["Langfuse Cloud EU"]
  W -- "dependency advisories" --> OSV["OSV.dev"]
```

Network boundaries: the Hetzner firewalls admit only 80/443 to the app VM and SSH from the administrator networks.
They do not filter the private network, so both VMs filter it on the host: the runner accepts the sandbox API (8081)
and its Beszel agent from the app VM only and blocks the cloud metadata service for containers; the app VM drops every
connection the runner opens, because the runner executes untrusted code and its `sandbox-runner` container holds
`docker.sock` (root on that VM). Connections opened by the app VM (worker -> runner, Beszel hub -> agents) still work.

## Review graph (cyclic state machine)

```mermaid
flowchart TD
  S((start)) --> LC[load_context<br/>kill switch · base-branch config · limits · contents · Check Run]
  LC -- skipped --> RS[report_skip] --> E((end))
  LC --> DA[diff_analyzer<br/>tree-sitter symbols · hotspots · LLM triage]
  LC --> SS[static_scan<br/>Bandit · Opengrep · Gitleaks in sandbox<br/>Trojan Source · OSV · injection detector in worker]
  DA --> PS[plan_security]
  SS --> PS
  PS -- "Send x N file groups" --> SR[security_review<br/>strong LLM · CWE/OWASP · exploit hypotheses]
  PS -- "no groups" --> RT[route_tests]
  SR --> RT
  RT -- "tests enabled" --> TG[test_generator<br/>functional + PoC tests]
  RT -- "no tests" --> EG
  TG --> SX[sandbox_executor<br/>head run · failure triage · base run]
  SX -- "test bug and iteration < 3" --> TG
  SX --> EG[evidence_gate<br/>deterministic severity policy]
  EG -- "critical or REQUEST_CHANGES" --> RA[request_approval<br/>Check Run action_required]
  RA --> HG{{hitl_gate<br/>interrupt}}
  HG -- discard --> DR[discard_review] --> E
  HG -- "publish / comment-only / downgrade" --> SY
  EG -- otherwise --> SY[synthesizer<br/>stale-SHA check · sanitised review · annotations]
  SY --> E
```

Shared state (`graph/state.py`) uses reducers so parallel branches merge safely: findings and hypotheses are appended,
the `scratchpad` is a key-value blackboard shared by agents (change intent, risk map, exploit hypotheses, rejected
LLM findings, base-run results), and `llm_usage` accumulates the cost of every call.

## Human approval sequence

```mermaid
sequenceDiagram
  participant GH as GitHub
  participant API as api
  participant Q as queue (Postgres)
  participant W as worker / graph
  participant M as maintainer
  GH->>API: pull_request.opened (signed)
  API->>Q: admit (allow-list, quota) + enqueue (per-PR lock)
  Q->>W: review_pull_request
  W->>GH: Check Run in_progress
  W->>W: agents ... evidence_gate => critical
  W->>GH: Check Run action_required [Publish | Comment | Discard]
  W-->>Q: interrupt (checkpoint, interrupt id stored)
  M->>GH: clicks "Publish review"
  GH->>API: check_run.requested_action (signed)
  API->>Q: check_run_action
  Q->>W: permission check (write+, not ghost/bot) -> resume(interrupt id)
  W->>GH: head SHA unchanged? publish review + annotations, Check Run failure
```

## Data model

| Table | Purpose |
|---|---|
| `installations` | allow-list flag, daily quota, suspension |
| `repositories` | visibility, per-repository pause switch |
| `webhook_deliveries` | idempotency by `X-GitHub-Delivery` |
| `review_runs` | status, SHAs, Check Run / review ids, interrupt id, Langfuse trace, cost, tokens, latency, per-agent usage |
| `findings` | final findings with CWE/OWASP, evidence and fingerprints |
| `audit_log` | append-only (UPDATE/DELETE/TRUNCATE blocked by triggers), SHA-256 hash chain, secrets redacted |
| `app_settings` | runtime kill switch |
| LangGraph tables | checkpoints (strict msgpack allow-list) and store (suppression memory) |
| Procrastinate tables | jobs, locks, events |

## Code map

| Path | Responsibility |
|---|---|
| `src/prreview/graph/` | state, builder, runner and one module per agent node |
| `src/prreview/languages/` | tree-sitter adapters (Python, JavaScript, TypeScript/TSX), hotspots, test framework detection |
| `src/prreview/tools/` | Bandit/Opengrep/Gitleaks parsers, Trojan Source detector, OSV SCA |
| `src/prreview/llm/` | provider factory, structured client with cost accounting, versioned prompts, output schemas |
| `src/prreview/guardrails/` | spotlighting, output sanitiser, secret redaction |
| `src/prreview/github/` | gateway (githubkit), fake GitHub, webhook signature, slash commands, Markdown rendering |
| `src/prreview/sandbox/` | signed protocol, worker client, runner service, Docker/gVisor executor, report parsers |
| `src/prreview/persistence/` | SQLAlchemy models, Alembic migrations, audit chain, recorder |
| `src/prreview/queue/` | Procrastinate app and tasks, admission control, handlers, inline mode |
| `src/prreview/api/` | webhook endpoint, dashboard (Jinja2 + HTMX), security headers |
| `src/prreview/evals/` | benchmark harness, metrics, red-team suite, dataset schemas |
| `src/prreview/devtools/` | development only: GitHub API + webhook simulator and `prreview demo` ([local-development.md](local-development.md)) |
| `sandbox_images/` | hardened tool and test images with fixed command templates |
| `infra/` | Terraform, cloud-init, Coolify and runner compose files |
