# ADR-0005: Executing untrusted code - dedicated VM, Docker + gVisor, two-phase network

- Status: accepted

## Context
A public app runs tests against code from arbitrary pull requests. Docker alone (shared kernel) is not a strong
security boundary.

## Decision
- A dedicated Hetzner VM runs only the sandbox runner; it holds **no GitHub or LLM credentials**. The worker downloads
  the tarball and sends it over the private network with an HMAC-signed, replay-protected request.
- Each job gets a throw-away workspace and containers with: gVisor (`runsc`), uid 10001, read-only rootfs, `noexec`
  tmpfs, `cap_drop=ALL`, `no-new-privileges`, memory/CPU/PID/file-size limits, wall-clock timeouts and forced cleanup.
- The workspace (`/work`) is a tmpfs-backed Docker volume capped in bytes and inodes (`PRREVIEW_RUNNER_WORKSPACE_SIZE`,
  default `1536m`; `PRREVIEW_RUNNER_WORKSPACE_INODES`, default 250000), so a job (build hooks, test code) can fill its
  own workspace but never the host disk. Docker discards a tmpfs volume when no running container uses it, so a
  hardened helper container (`sleep`, no network) keeps it mounted and copies files in and out for the whole job. A
  failure with a full workspace is reported as `workspace full` and judged an environment problem. The pages are RAM:
  size the VM for `max_concurrency x (memory + workspace_size)` plus about 1 GiB for the host.
- Archives are repacked defensively (no links/devices, no `..`/absolute paths, size and file-count limits, generated
  tests may not overwrite repository files).
- Phase 1 (dependency install) can reach only PyPI/npm through an allow-list proxy on an internal network; npm runs with
  `--ignore-scripts`. Phase 2 (tests) runs with `--network none`. The development/CI proxy (`infra/dev/squid.conf`)
  applies the production rules: HTTPS `CONNECT` only, exact host names (`dstdomain -n`), no private or link-local
  destinations, sandbox subnet only.
- Commands are fixed templates baked into the images; the LLM only writes test files.
- Reports written by untrusted code are parsed with `defusedxml` and size limits; symlinked reports are ignored. A failed
  test is an `assertion` only when the test's own check failed (pytest's rewritten `assert`, `AssertionError` /
  `ERR_ASSERTION`, Jest matcher results) and, when the report shows where, it was raised in the test file: a crash of
  the code under test (including an `assert` inside product code) never counts as proof-of-concept evidence.
- Static analysis fails closed. A driver in the tools image (`sandbox_images/tools/static_scan.py`) runs each scanner
  with its own time budget and writes `<tool>.json` atomically, then `<tool>.status` last. A tool without a status
  (timeout, crash), with an unexpected exit code, or with a missing, empty, unreadable or oversized report is an error
  recorded on the review ("results may be partial"), never an empty list of findings; "nothing to scan" is `skipped`.
  - Repository file names are untrusted: scanners receive them after `--` and prefixed with `./`, Bandit's default
    path exclusions (any path containing `.git`, `.tox`, ...) are disabled, and gitleaks runs with a fixed
    configuration on a copy of the files, so a pull request cannot supply `.gitleaks.toml` or `.gitleaksignore`.
  - Reports are reduced inside the sandbox to the fields the worker parses, to results on added lines, and to at most
    50 results per rule and file and 1000 per tool, most severe first; omissions are reported. A pull request cannot
    hide a real finding by generating thousands of others.
  - Secret scanning covers every added or modified text file (`.env`, YAML, JSON, Dockerfiles, scripts, ...), not
    only the languages enabled for SAST; secret values are redacted inside the sandbox.
- Admission control: the runner waits at most `PRREVIEW_RUNNER_QUEUE_TIMEOUT_S` (default 30 s) for a free slot, then
  answers `503` with `Retry-After`. The worker's client retries busy or unreachable runners for a bounded time with a
  fresh signed job, waits for each response at most the job's own time limits plus a margin, and turns every
  transport, protocol or validation error into a `SandboxError`. The graph nodes give their sandbox calls a budget
  below their LangGraph timeouts, so an unavailable runner degrades a review instead of failing it.

## Consequences
- An abuse suite (network, metadata service, rootfs writes, capabilities, environment secrets, fork bomb, memory, disk
  and inode exhaustion, egress allow-list) runs in CI under gVisor and locally under runc.
- Python packages may still run build hooks during installation (with network limited to the registries and no secrets);
  this residual risk is documented in the threat model.
- The workspace competes with the sandboxes for RAM; projects whose dependencies exceed the workspace quota get an
  "environment" verdict instead of test results. A disk-backed quota (XFS project quotas on a dedicated Docker data
  disk) would lift that limit without using RAM.
