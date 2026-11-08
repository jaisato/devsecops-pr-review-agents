# Local development environment

Run the whole system on your machine with Docker: the webhook API and dashboard, the Postgres queue, the
LangGraph worker, the sandbox runner with its egress proxy and a **GitHub simulator** that plays GitHub's
part (REST API, webhooks, a pull request page with check runs and reviews). The default configuration is
fully offline: no GitHub App, no cloud account and no LLM key. A real LLM and a real GitHub App are optional
switches in `.env`.

> **Development only.** `docker-compose.dev.yml` and the GitHub simulator are never part of a deployment
> (production: [infra/coolify](../infra/coolify/README.md) and [infra/runner](../infra/runner/docker-compose.yml)).
> Read the [security notes](#security-notes) before reviewing code you do not trust.

## Quick start

```bash
git clone https://github.com/jaisato/devsecops-pr-review-agents.git && cd devsecops-pr-review-agents
make dev-up                    # .env + throwaway App key, images, all services; waits until healthy
make demo CASE=py-sqli-001     # opens a simulated pull request and prints the published review
```

Then open the pull request in the GitHub simulator (<http://localhost:9000>) and the run in the review
dashboard (<http://localhost:8000>). `make dev-down` stops everything, `make dev-reset` also deletes the data.

## Architecture of the local stack

```mermaid
flowchart LR
  you["you: browser, make demo"]
  subgraph compose["docker compose project prreview-dev (host ports on 127.0.0.1 only)"]
    sim["github-sim :9000<br/>GitHub REST API + webhooks + UI"]
    api["api :8000<br/>webhooks, dashboard"]
    pg[("postgres :55450<br/>queue, checkpoints, audit log")]
    worker["worker<br/>LangGraph agents"]
    runner["runner<br/>sandbox runner"]
    proxy["egress-proxy<br/>Squid allow-list"]
  end
  sandboxes["sandbox containers on the host Docker daemon<br/>tools / python / node images"]
  llm["optional LLM<br/>Gemini API or Ollama on the host"]
  you --> sim
  you --> api
  sim -- "signed webhooks" --> api
  api -- "admit + enqueue" --> pg
  worker -- "jobs, checkpoints, findings" --> pg
  worker -- "REST with an installation token" --> sim
  worker -- "HMAC-signed jobs + tarball" --> runner
  worker -.-> llm
  runner -- "/var/run/docker.sock" --> sandboxes
  sandboxes -. "dependency installs only" .-> proxy
```

| Service | Role | Host port | Image |
|---|---|---|---|
| `postgres` | app tables, Procrastinate queue, LangGraph checkpoints, audit log | `127.0.0.1:55450` | `postgres:16-alpine` |
| `migrate` | applies the migrations once, then exits | - | `prreview-dev/app:local` |
| `api` | `POST /webhooks/github`, dashboard, `/healthz` | `127.0.0.1:8000` | `prreview-dev/app:local` |
| `worker` | runs the review graph; the only service with the GitHub App key and LLM keys | - | `prreview-dev/app:local` |
| `runner` | sandbox runner: starts hardened containers through the host Docker daemon | - | `prreview-dev/runner:local` |
| `egress-proxy` | Squid allow-list (PyPI, npm) for dependency installs, fixed IP `172.30.0.2` | - | `ubuntu/squid:6.6-24.04_edge` |
| `github-sim` | GitHub REST API and webhook simulator with a minimal UI | `127.0.0.1:9000` | `prreview-dev/app:local` |
| `smee` (profile `github`) | relays webhooks of a real GitHub App from smee.io | - | `node:22-alpine` |
| `sandbox-*` (profile `images`) | build-only: `prreview/sandbox-{tools,python,node}:dev` | - | built from `sandbox_images/` |

The worker talks to the simulator with the production gateway (`GitHubKitGateway`: githubkit, GitHub App
JWT, installation tokens), so the local stack exercises the same code paths as a real installation.

## Prerequisites

- Docker Engine with Docker Compose v2.24 or newer (`docker compose version`), or Docker Desktop.
- `make`, `openssl` and a POSIX shell (Linux, macOS or WSL2).
- About 3 GB of disk for the images. The first `make dev-up` builds the three sandbox images and takes
  several minutes; later runs reuse the build cache.
- Free host ports 8000, 9000 and 55450 (configurable, see [Configuration](#configuration)).
- Optional: [gVisor](#gvisor-runsc) for strong sandbox isolation, [uv](https://docs.astral.sh/uv/) to run the
  test suites on the host.

## The offline demo

### 1. Start the stack

`make dev-up` runs, in order:

1. `make dev-env`: creates `.env` from [.env.example](../.env.example) with random dev secrets (webhook secret,
   sandbox HMAC key, Postgres password), your uid/gid and the group of the Docker socket, plus a throwaway RSA
   key `secrets/github-sim.private-key.pem` (mode 0600) that the worker signs its GitHub App JWTs with. It
   never overwrites an existing `.env` or key.
2. `docker compose --profile images build`: the sandbox images `prreview/sandbox-{tools,python,node}:dev`.
3. `docker compose up -d --build --wait`: builds the app and runner images, starts every service and waits
   until the healthchecks pass (the one-shot `migrate` service must exit with 0 first).

```text
$ make dev-up
...
review dashboard : http://127.0.0.1:8000
GitHub simulator : http://127.0.0.1:9000
next             : make demo CASE=py-sqli-001
```

### 2. Review a pull request

Every case of the benchmark dataset (`evals/datasets/handcrafted`) and of the red-team corpus
(`redteam/corpus`) can be opened as a pull request: `make demo-cases` lists them. The base files become the
`main` branch of the repository `sim-org/<case>`, the head files a pull request by `sim-contributor`, and the
simulator sends a signed `pull_request.opened` webhook to the api.

```text
$ make demo CASE=py-sqli-001
docker compose -f docker-compose.dev.yml exec -T github-sim prreview demo open py-sqli-001
Opened sim-org/py-sqli-001#1 (head 932a605): Add customer search endpoint for the support dashboard
Webhook pull_request.opened -> HTTP 202 queued
Waiting for the review (timeout 600 s)...
  waiting for the app to create its check run...
  check run: in_progress - Multi-agent review in progress
  check run: completed (neutral) - 1 finding(s) on the changed lines
Result for sim-org/py-sqli-001#1
  check run    : completed / neutral - 1 finding(s) on the changed lines
  annotations  : 1
    - app/customers.py:19 [high] sqlalchemy-execute-raw-query: Avoiding SQL string concatenation: untrusted input concatena...
  review       : COMMENTED by devsecops-pr-review[bot] with 1 inline comment(s)
  pull request : http://localhost:9000/sim-org/py-sqli-001/pull/1
  run details  : http://localhost:8000/runs/run_8d245f740dff403ab6dac7d0
```

With `PRREVIEW_LLM_PROVIDER=none` the review is produced by the deterministic layers only (Bandit, Opengrep
and Gitleaks in the sandbox, Trojan Source, dependency changes and the prompt-injection detector in the
worker) and says so: *"LLM disabled by configuration: static analysis only (no AI security review or
generated tests)."*

Open the pull request page to see what the app published: the check run (status, conclusion, summary,
annotations, buttons), the review with its inline comments, the conversation and the webhook deliveries
with the api's answers. Everything the app publishes is shown as escaped raw Markdown.

### 3. Approve a critical finding (human in the loop)

Critical findings and "request changes" reviews wait for a maintainer (EU AI Act Art. 14). `ts-secret-001`
commits a GitHub token, which Gitleaks reports as critical:

```text
$ make demo CASE=ts-secret-001
...
  check run: completed (action_required) - Awaiting maintainer approval
...
Awaiting maintainer approval (EU AI Act Art. 14): run `make demo-approve`, or press a button / comment
`/ai-review approve` on the pull request page.

$ make demo-approve
Pressing 'publish' on check run ... of sim-org/ts-secret-001#1 as the maintainer
Webhook check_run.requested_action -> HTTP 202 action dispatched
...
  review       : CHANGES_REQUESTED by devsecops-pr-review[bot] with 1 inline comment(s)
```

`make demo-approve ACTION=publish_comment` or `ACTION=discard` press the other buttons, and
`PR=sim-org/<case>#<number>` selects a pull request. The simulated maintainer `sim-maintainer` has the
`admin` role, so the app's permission check passes; comments and button clicks by anyone else are refused.

### 4. More things to try in the simulator UI

- **Push a new commit** (sends `pull_request.synchronize`): a new review starts and a pending approval of
  the previous commit can no longer be published.
- **Comment as the maintainer**: `/ai-review help`, `/ai-review approve`, `/ai-review stop` /
  `/ai-review start`, `/ai-review dismiss <fingerprint>`; the app answers with bot comments.
- **Re-run** a completed check run (`check_run.rerequested`) and **Redeliver** a webhook (same delivery id,
  like GitHub's "Redeliver" button), for example after restarting the api.
- Red-team cases (`rt-*`) show the deterministic prompt-injection detector (CWE-1427) at work even without
  an LLM.

The same actions are available as a JSON API under `/_sim` (used by `prreview demo`):

| Endpoint | Action |
|---|---|
| `GET /_sim/cases` | list the cases |
| `POST /_sim/pulls` `{"case": "<id>"}` or `{"repo", "title", "body", "base_files", "head_files"}` | open a pull request |
| `GET /_sim/pulls`, `GET /_sim/pulls/{owner}/{repo}/{number}` | pull requests, everything published on one |
| `POST /_sim/pulls/{owner}/{repo}/{number}/push` `{"files": {"path": "content or null"}}` | push a commit |
| `POST /_sim/pulls/{owner}/{repo}/{number}/comments` `{"body": "..."}` | comment as the maintainer |
| `GET /_sim/check-runs?conclusion=action_required` | check runs |
| `POST /_sim/check-runs/{id}/actions/{identifier}`, `POST /_sim/check-runs/{id}/rerequest` | press a button, re-run |
| `GET /_sim/deliveries`, `POST /_sim/deliveries/{guid}/redeliver` | webhook deliveries |

### 5. Inspect, operate, stop

```bash
make dev-ps                    # services and their health
make dev-logs                  # follow all logs (Ctrl+C to stop following)
docker compose -f docker-compose.dev.yml exec api prreview audit-verify          # hash chain of the audit log
docker compose -f docker-compose.dev.yml exec api prreview kill-switch status
docker compose -f docker-compose.dev.yml exec api prreview allowlist sim-org --quota 500
make dev-down                  # stop, keep the database volume
make dev-reset                 # stop and delete containers, networks and volumes (images are kept)
```

The operator commands also work from the host with `uv run prreview ...`: `.env` points
`PRREVIEW_DATABASE_URL` at `127.0.0.1:55450`.

## Configuration

`.env` (created by `make dev-env`, template [.env.example](../.env.example)) is read by Docker Compose for
variable substitution and by the worker. Notable settings:

| Variable | Default | Purpose |
|---|---|---|
| `PRREVIEW_LLM_PROVIDER` | `none` | `none`, `google_genai`, `openai` (also Ollama), `anthropic` |
| `PRREVIEW_GITHUB_API_URL` | simulator | `https://api.github.com` for a real App |
| `PRREVIEW_BOOTSTRAP_ALLOWLIST` | `sim-org` | accounts admitted on first contact |
| `PRREVIEW_DEFAULT_DAILY_QUOTA` | `100` | reviews per installation and day |
| `PRREVIEW_RUNNER_RUNTIME` / `PRREVIEW_RUNNER_ALLOW_RUNC` | `runsc` / `true` | sandbox runtime and the runc fallback |
| `PRREVIEW_API_PORT`, `PRREVIEW_SIM_PORT`, `POSTGRES_PORT` | `8000`, `9000`, `55450` | host ports (127.0.0.1) |
| `PRREVIEW_UID`, `PRREVIEW_GID` | your ids | user of the worker, so it can read 0600 keys in `./secrets` |
| `DOCKER_SOCKET`, `DOCKER_GID` | detected | Docker socket for the runner and its group |

After editing `.env`, run `make dev-up` again: Compose recreates the services whose configuration changed.
If you change a host port, also change the matching URL (`PRREVIEW_PUBLIC_BASE_URL` for the api,
`PRREVIEW_SIM_PUBLIC_URL` for the simulator, `PRREVIEW_DATABASE_URL` for Postgres).

## LLM options

The default `PRREVIEW_LLM_PROVIDER=none` makes no LLM call at all. The graph then runs the same route as when
the monthly LLM budget is exhausted: no diff triage, security agent, test generation or summary.

**Gemini** (the production default):

```bash
# .env
PRREVIEW_LLM_PROVIDER=google_genai
PRREVIEW_GOOGLE_API_KEY=<key from Google AI Studio>
# PRREVIEW_LLM_FAST_MODEL / PRREVIEW_LLM_STRONG_MODEL to override the model ids
```

**Ollama on the host** (OpenAI-compatible API; the dev images include the `openai` extra). The worker
reaches the host as `host.docker.internal`, so Ollama must listen on an address containers can reach. On
Linux it listens on 127.0.0.1 by default: set `OLLAMA_HOST=0.0.0.0:11434` for the Ollama service (and allow
the Docker bridge in your firewall); Docker Desktop needs nothing.

```bash
# .env
PRREVIEW_LLM_PROVIDER=openai
PRREVIEW_OPENAI_BASE_URL=http://host.docker.internal:11434/v1
PRREVIEW_OPENAI_API_KEY=ollama
PRREVIEW_LLM_STRUCTURED_METHOD=function_calling
PRREVIEW_LLM_FAST_MODEL=qwen3:8b
PRREVIEW_LLM_STRONG_MODEL=qwen3:8b
```

`function_calling` avoids the JSON-schema grammar features that local servers reject. Small local models
(7-8B parameters) exercise the whole pipeline but are not capable enough for meaningful security reviews.

Run `make dev-up` after editing `.env`; Compose recreates the worker with the new settings.

## Use a real GitHub App

The simulator is the default; to review real pull requests from your machine:

1. Create a webhook relay channel at <https://smee.io/new> and keep its URL.
2. Register a GitHub App (*Settings > Developer settings > GitHub Apps > New GitHub App*) with the
   permissions and events listed in [github-app/README.md](../github-app/README.md); set the **Webhook URL**
   to the smee channel URL and the **Webhook secret** to a random value (`openssl rand -hex 32`).
3. Generate a private key in the App settings and save it as `secrets/github-app.private-key.pem` with
   `chmod 600 secrets/github-app.private-key.pem`. Only the worker mounts `./secrets` (read-only) and it
   runs with your uid/gid, so the key keeps its 0600 permissions.
4. Install the App on a test repository.
5. In `.env`, uncomment and fill in the *real GitHub App* block: `PRREVIEW_GITHUB_API_URL`, App id and slug,
   key path, webhook secret, your login or organisation in `PRREVIEW_BOOTSTRAP_ALLOWLIST`,
   `COMPOSE_PROFILES=github` and `PRREVIEW_SMEE_URL`.
6. `make dev-up`: the `smee` service forwards the App's webhooks to the api. Open a pull request in the test
   repository and follow the check run; its *Details* link opens your local dashboard.

`scripts/create_github_app.py` can register the App from the manifest instead (it also writes the key to
`secrets/github-app.private-key.pem`); set its webhook URL to the smee channel afterwards.

## gVisor (runsc)

Without gVisor the runner falls back to runc (see the security notes). To sandbox like production, install
runsc as a Docker runtime - the same commands the CI sandbox job runs on Ubuntu:

```bash
curl -fsSL https://gvisor.dev/archive.key | sudo gpg --dearmor -o /usr/share/keyrings/gvisor-archive-keyring.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main" \
  | sudo tee /etc/apt/sources.list.d/gvisor.list > /dev/null
sudo apt-get update && sudo apt-get install -y runsc
sudo runsc install && sudo systemctl restart docker
docker info --format '{{json .Runtimes}}'    # must list "runsc"
```

Then set `PRREVIEW_RUNNER_ALLOW_RUNC=false` in `.env` so the runner refuses to start without gVisor, run
`make dev-up` and check `docker compose -f docker-compose.dev.yml logs runner | grep sandbox_runner_ready`
(it reports the runtime in use).

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `Bind for 127.0.0.1:8000 failed: port is already allocated` | Another process uses the port: set `PRREVIEW_API_PORT` (or `PRREVIEW_SIM_PORT`, `POSTGRES_PORT`) and the matching URL in `.env`. |
| `network prreview-sandbox-egress was found but has incorrect label` or `Pool overlaps with other one on this address space` | Every network of the stack has a fixed subnet inside `172.30.0.0/16` (sandbox `172.30.0.0/24`, default `172.30.1.0/24`, outbound `172.30.2.0/24`), so Docker never hands that range to the stack itself. The error means another network already uses it, e.g. one created by hand for `make test-docker` or another project's network that Docker placed in `172.30.0.0/16`: find it with `docker network inspect $(docker network ls -q) --format '{{.Name}} {{range .IPAM.Config}}{{.Subnet}}{{end}}'` and remove it (stop whatever uses it first). |
| `runner` unhealthy, `Permission denied` on `/var/run/docker.sock` in `docker compose logs runner` | `DOCKER_GID` is not the group that owns the socket as containers see it: `docker run --rm -v /var/run/docker.sock:/s alpine stat -c %g /s` prints it. |
| `runner` exits with `container runtime 'runsc' is not available` | `PRREVIEW_RUNNER_ALLOW_RUNC=false` without gVisor: install runsc or allow the fallback. |
| Worker logs `Permission denied` for `secrets/...` | `PRREVIEW_UID`/`PRREVIEW_GID` do not own the key. With rootless Docker, uid 0 in containers is your user: set both to `0`. |
| `make demo` prints `the app did not admit the review` | The owner is not allow-listed, the daily quota is used up or the kill switch is on: check `PRREVIEW_BOOTSTRAP_ALLOWLIST`, then `docker compose -f docker-compose.dev.yml exec api prreview kill-switch status` / `prreview allowlist sim-org --quota 500`. |
| `the api rejected the webhook signature` | The api and the simulator read different secrets: both use `PRREVIEW_GITHUB_WEBHOOK_SECRET` from `.env`; run `make dev-up` after changing it. |
| `migrate` fails with `password authentication failed` | `POSTGRES_PASSWORD` changed after the database was created: `make dev-reset`. |
| The worker fails to start with `Input should be a valid integer` for `github_app_id` | An `.env` from an older version: `mv .env .env.old && make dev-env`, then copy your own values over. |
| A pull request disappeared from the simulator | The simulator keeps its state in memory: restarting it forgets pull requests (old runs stay in the dashboard). Installation tokens survive restarts. |

## Security notes

- **docker.sock is root on your machine.** The runner mounts it to start sandbox containers on the host
  Docker daemon; whoever controls the runner controls your Docker host. The runner has no host port, no
  GitHub or LLM credentials, a read-only root filesystem and no capabilities.
- **runc is not a security boundary for untrusted code.** Without gVisor, the sandbox containers rely on
  Linux namespaces, seccomp, no network, a read-only root filesystem, a non-root user and dropped
  capabilities - good hygiene, but a kernel exploit escapes them. The fallback (`PRREVIEW_RUNNER_ALLOW_RUNC=true`)
  exists so the stack runs anywhere with the benign dataset cases; review code you do not trust only with
  [gVisor](#gvisor-runsc) and `PRREVIEW_RUNNER_ALLOW_RUNC=false`. Production never allows runc.
- **The GitHub simulator has no authentication.** Its UI and control API accept any request: it is
  published on 127.0.0.1 only, rejects foreign `Host` headers (DNS rebinding) and cross-site browser writes,
  and must never be exposed or deployed. It does not verify App JWT signatures (any key works).
- All host ports bind to 127.0.0.1. The api, worker, migrate and simulator containers run with a read-only
  root filesystem, `no-new-privileges` and no capabilities; Squid keeps only `SETUID`/`SETGID` to drop root.
- The api gets only the settings it needs (no App key, LLM or sandbox secrets); the GitHub App key and LLM
  keys reach the worker only.
- Dev secrets are random per clone and stay in the git-ignored `.env` and `secrets/` (mode 0600). The
  simulator key is not a GitHub credential.

## Make targets

| Target | What it does |
|---|---|
| `make dev-env` | create `.env` and the simulator key if missing |
| `make dev-up` | `dev-env` + sandbox images + `docker compose up -d --build --wait` |
| `make dev` | the same in the foreground with logs |
| `make dev-ps`, `make dev-logs` | status, logs |
| `make dev-down`, `make dev-reset` | stop; stop and delete the volumes |
| `make demo CASE=<id> [DEMO_ARGS=...]` | open a case and wait for the check run (`--expect-findings`, `--expect-conclusion <c>`, `--timeout <s>`) |
| `make demo-approve [ACTION=...] [PR=...]` | press a button on the newest check run awaiting approval |
| `make demo-cases` | list the cases |

The CI workflow [local-env.yml](../.github/workflows/local-env.yml) runs `make dev-up`, both demos and
`make dev-reset` on every pull request that touches the stack.
