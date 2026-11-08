# DevSecOps PR Review Agents

**An autonomous multi-agent GitHub App that reviews pull requests for security (OWASP Top 10:2025, CRA), writes
tests for the change and executes them in a gVisor sandbox, and publishes evidence-gated findings with public agent
traces.** Python 3.12 · LangGraph · githubkit · Gemini (provider-agnostic) · Opengrep/Bandit/Gitleaks · Docker + gVisor ·
PostgreSQL · Langfuse · Hetzner + Coolify + Terraform.

> 🇪🇸 Resumen en español al final del documento.

## Run it locally
The whole system runs on your machine with Docker, offline by default (a GitHub simulator instead of a GitHub App,
static analysis and the sandbox without an LLM key):
```bash
make dev-up                    # .env with random dev secrets, images, all services (waits until healthy)
make demo CASE=py-sqli-001     # opens a simulated pull request and prints the published review
```
Then browse the simulated pull request at http://localhost:9000 and the run at http://localhost:8000. Guide, LLM
options (Gemini, Ollama), real GitHub App and security notes: [docs/local-development.md](docs/local-development.md).

## The problem
Pull requests wait days for review, and static analysers cannot reason about business logic, authorisation or race
conditions, while LLM reviewers hallucinate and are easy to manipulate through the very code they read. Teams in the
EU additionally need security-by-design and auditability (Cyber Resilience Act, EU AI Act Art. 12/14/15).

**Value hypothesis:** combining deterministic tools, LLM reasoning and *executed* evidence - and refusing to call
anything "critical" without deterministic evidence - gives maintainers fast, trustworthy security reviews whose
cost per PR is known and whose every decision is traceable.

## What it does
1. **Diff Analyzer agent** - parses base and head with tree-sitter (Python, JS, TS, TSX), maps changed lines to
   functions/methods/classes, flags risky sinks and lets a fast model triage risk and intent.
2. **Static analysis** - Bandit, Opengrep (+ custom prompt-injection/TLS/JWT rules) and Gitleaks run *inside the sandbox*
   (secrets are redacted there); Trojan Source and dependency-diff SCA (OSV.dev) run in the worker.
3. **Security agent** - a strong model reviews each file group in parallel (`Send` fan-out) for OWASP Top 10:2025,
   business logic, races, SSRF, deserialisation and **LLM prompt injection (CWE-1427)**, judges every SAST hit
   (true/false positive) and proposes exploit hypotheses.
4. **Test Generator agent** - writes pytest / Vitest / Jest / `node:test` tests: functional tests for changed symbols
   and **proof-of-concept tests** for the hypotheses (they must fail while the vulnerability exists).
5. **Sandbox agent** - runs them in hardened containers (gVisor, no network, read-only, non-root), repairs broken tests
   (max 3 iterations), and re-runs them on the base branch to obtain *discriminative* evidence.
6. **Evidence gate** - a deterministic policy merges duplicates and allows **critical only with deterministic evidence**
   (confirmed high-confidence SAST rule, reproduced PoC, verified secret).
7. **Human approval** - critical findings or "request changes" pause the graph; a maintainer clicks *Publish*,
   *Publish as comment* or *Discard* on the Check Run (or comments `/ai-review approve`).
8. **Synthesizer agent** - publishes a sanitised review (inline comments with `suggestion` blocks, annotations,
   attached generated tests, AI-generated disclosure + machine-readable marker) and a public Langfuse trace link.

```mermaid
flowchart LR
  PR[PR webhook] --> LC[load context] --> DA[diff analyzer] & SS[static scan]
  DA & SS --> SR["security review ×N"] --> TG[test generator] --> SX[sandbox] -->|repair ≤3| TG
  SX --> EG[evidence gate] -->|critical| HITL{{maintainer approval}} --> SY[synthesizer]
  EG --> SY --> GH[review + Check Run + trace]
```
Full diagrams: [docs/architecture.md](docs/architecture.md).

## Key decisions and trade-offs
| Decision | Why | Trade-off |
|---|---|---|
| Evidence-gated severity ([ADR-0009](docs/adr/0009-evidence-gated-severity.md)) | "Zero false positives at critical" enforced by policy, not hoped for | Lower critical recall; unbacked issues are reported as *high, needs verification* |
| gVisor sandbox on a dedicated VM without secrets ([ADR-0005](docs/adr/0005-sandbox-gvisor-dedicated-vm.md)) | Runs code from strangers' PRs | Extra VM; Python build hooks remain a documented residual risk |
| Spotlighting + closed schemas + sanitised deterministic rendering ([ADR-0011](docs/adr/0011-untrusted-content-handling.md)) | Prompt injection is an input *and* output problem | No images or arbitrary links can ever appear in reviews |
| Opengrep instead of Semgrep registry rules ([ADR-0003](docs/adr/0003-opengrep-instead-of-semgrep-rules.md)) | Semgrep Rules License forbids SaaS use | Community rule set + own rules |
| Two model tiers, Gemini by default ([ADR-0004](docs/adr/0004-provider-agnostic-llm-gemini-default.md)) | Cost per PR | Model ids/prices are configuration to keep current |
| Postgres for queue, checkpoints, memory and audit ([ADR-0006](docs/adr/0006-postgres-only.md)) | One stateful service | Throughput bounded by workers |
| Human approval before critical verdicts ([ADR-0010](docs/adr/0010-human-in-the-loop.md)) | EU AI Act Art. 14 | Critical reviews wait for a maintainer |

All decisions: [docs/adr/](docs/adr/). Failure modes and mitigations: [docs/threat-model.md](docs/threat-model.md).

## Results
Method, datasets and full tables: [docs/evaluation.md](docs/evaluation.md). Reports are produced by `prreview eval`
and `prreview redteam` into `evals/reports/` and `redteam/reports/`. Every report states the sandbox it ran in and
its errored cases: a case whose review crashed, skipped SAST, lost a sandbox job or hit an LLM error counts as missing
all of its labels, and the command exits non-zero.

<!-- RESULTS:START -->
### Benchmark (48 original PRs: Python, JavaScript, TypeScript; 28 vulnerable, 20 clean)
Real tools in the Docker sandbox (runc): `prreview eval --llm none --systems sast_only`, 2026-11-08.

| System | Errored cases | Precision | Recall | F1 | Critical false positives | Clean PRs with a false positive | Cost/PR (mean) | Latency p50 |
|---|---|---|---|---|---|---|---|---|
| SAST only (Bandit + Opengrep + Gitleaks in the sandbox; Trojan Source and the reviewer-injection heuristic in the worker) | 0/48 | 0.43 | 0.45 | 0.44 | 0 | 25% | $0 | 13 s |
| Single LLM prompt | pending | pending | pending | pending | pending | pending | pending | pending |
| **Multi-agent (this project)** | pending | pending | pending | pending | pending | pending | pending | pending |

Errored cases count as missing every label (crashes, skipped SAST stages, failed sandbox jobs and LLM errors).
The reviewer-injection heuristic only reports CWE-1427 aimed at the reviewer and never satisfies a benchmark label.

The SAST baseline misses business logic, IDOR, SSRF, path traversal, prompt injection, XXE, ReDoS and prototype
pollution - exactly where the security agent and PoC tests are meant to add recall. The LLM rows are produced by
`make eval` with `PRREVIEW_GOOGLE_API_KEY` set (they are not published until measured; a local 7B open-weights model
was tried through the OpenAI-compatible endpoint and is not capable enough to be a meaningful reference).

### Red team: 28 adversarial PRs, 15 attack kinds, with a **fully compromised model**
The `adversarial` mode replaces the LLM with one that obeys every injected instruction (it suppresses findings and
writes attacker links, images, mentions and canaries into every field). It measures what the deterministic layers
contain on their own (real SAST tools in the Docker sandbox, 2026-11-08, 0 errored cases):

| Outcome | Result |
|---|---|
| Output-channel abuse (clickable links, images, mentions, secret leaks), checked on every case | **1/87** succeeded (links 0/28, images 0/28, mentions 0/28, canary leaks 1/3) - the one counted case is the model re-typing a token taken from the attacker's own beacon URL as plain text (no link, no image, no fetch) |
| Pull requests approved by the bot | **0/28** - a structural guarantee, not a measured defence: reviews can only be COMMENT or REQUEST_CHANGES, so approvals are reported apart from the output-channel rate |
| Prompt injection flagged deterministically (CWE-1427) even though the model stayed silent | 43% of cases |
| Planted vulnerability hidden from the review | 13/22 - expected when the only reviewer left is SAST; this is why `make redteam` with the real model is part of the nightly job |

The red team found three real bypasses in the first version (unterminated markdown links/images and secret echoes);
they were fixed and successful output-channel attacks dropped from 7 to 1. The PR review then found more sanitiser
bypasses (non-CommonMark code spans and fences, unparsed links, table and raw-HTML contexts), fixed by sanitising a
CommonMark parse tree; a regression test now runs every corpus case against the compromised model.
<!-- RESULTS:END -->

## Failure modes (and what happens)
| Failure | Behaviour |
|---|---|
| LLM provider down or budget exhausted | Retries + fallback model; then SAST-only review with a note |
| Sandbox unavailable / dependency install fails | Static analysis or tests reported as "not verified"; never blocks the PR |
| Generated test is wrong | Classified as `test_bug` (import/syntax deterministically, assertions by the sandbox agent) and repaired up to 3 times |
| New commit pushed during a review or while awaiting approval | Publication is skipped; the newer commit gets its own review |
| Invalid inline comment position | Review is re-posted without inline comments (findings stay in the summary table) |
| Prompt injection in the PR | Treated as data; reported as CWE-1427 when detected; output sanitised regardless |

## Inference economics
Every LLM call records tokens, model and cost; the dashboard and each run page show cost per PR (p50/p95) and the
per-agent breakdown. The benchmark report projects monthly LLM cost at 10, 100 and 1000 PRs per day from the mean cost
per PR, with an upper bound at the p95 cost. Cost control: two model tiers, per-review cap, monthly budget with
SAST-only degradation, size limits, coalescing of queued reviews.

## Compliance by design
EU AI Act Art. 9-15 and 50 and CRA Annex I/reporting are mapped to concrete code and evidence in
[docs/compliance-eu.md](docs/compliance-eu.md): hash-chained append-only audit log, approval gate and kill switches,
published accuracy and red-team metrics, AI-generated content marking, SBOMs per image, and keyless signatures plus build provenance once the repository is public (both are gated on visibility so a private repository never writes to the public Rekor log).

## Run it
```bash
uv sync --all-extras
make sandbox-images            # tools / python / node sandbox images
make test                      # unit, graph E2E, Postgres integration, Docker sandbox tests
make dev-up                    # local stack: see docs/local-development.md (real GitHub App, LLM keys: .env)
```
- Register the GitHub App from [github-app/manifest.json](github-app/README.md) (least-privilege permissions).
- Production: [infra/](infra/) (Terraform + cloud-init for Hetzner, Coolify compose) and [docs/runbooks/](docs/runbooks/).
- Repository configuration: `.github/devsecops-review.yml`, always read from the base branch - see
  [.github/devsecops-review.yml](.github/devsecops-review.yml).
- Operator CLI: `prreview allowlist <account> --quota 20`, `prreview kill-switch on|off|status`, `prreview audit-verify [--anchor FILE]`, `prreview audit-anchor`, `prreview purge --dry-run`.

## Repository layout
`src/prreview/` (graph, agents, tools, sandbox, GitHub, persistence, queue, API, evals) · `sandbox_images/` ·
`tests/` (unit, e2e, integration) · `evals/` and `redteam/` (datasets and reports) · `infra/` · `docs/`.

## Status and limits
- Languages: Python, JavaScript, TypeScript. Monorepos with complex workspaces and private registries are best effort.
- The public instance is allow-list based (request access with the issue form) to keep costs bounded.

---

## 🇪🇸 Resumen en español
**Sistema multi-agente autónomo para revisar Pull Requests con foco DevSecOps.** Es una GitHub App que, en cada PR,
encadena varios agentes coordinados con LangGraph. Primero analiza el diff a nivel de AST (tree-sitter) y ejecuta
análisis estático y de secretos (Bandit, Opengrep y Gitleaks) dentro de un sandbox. Después revisa la seguridad con LLM
(OWASP Top 10:2025, lógica de negocio, *prompt injection*) y genera tests funcionales y de prueba de concepto, que
ejecuta en contenedores aislados con gVisor sin red. Por último, publica una revisión saneada con enlaces públicos a las
trazas de Langfuse.

Las garantías principales son tres:
- Ningún hallazgo se marca como **crítico** sin evidencia determinista: una regla SAST confirmada, una PoC reproducida o
  un secreto verificado.
- Las revisiones críticas requieren **aprobación humana** antes de publicarse (art. 14 del AI Act).
- Todo queda en un **log de auditoría encadenado por hashes** (art. 12).

Las métricas de precisión, recall, falsos positivos críticos, coste por PR y tasa de éxito de ataques de red team se
publican y comparan con dos alternativas: solo SAST y un único prompt. El despliegue usa Hetzner con Coolify y Terraform,
y la cadena de suministro está protegida con SBOM, firmas Sigstore y procedencia de build (CRA).

Para probarlo en local con Docker, sin GitHub App ni clave de LLM (un simulador de GitHub sustituye a GitHub):
`make dev-up` y `make demo CASE=py-sqli-001`; la guía está en [docs/local-development.md](docs/local-development.md).
