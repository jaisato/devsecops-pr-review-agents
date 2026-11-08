# ADR-0005: Executing untrusted code - dedicated VM, Docker + gVisor, two-phase network

- Status: accepted

## Context
A public app runs tests against code from arbitrary pull requests. Docker alone (shared kernel) is not a strong
security boundary.

## Decision
- A dedicated Hetzner VM runs only the sandbox runner; it holds **no GitHub or LLM credentials**. The worker downloads
  the tarball and sends it over the private network with an HMAC-signed, replay-protected request.
- Each job gets a throw-away volume and containers with: gVisor (`runsc`), uid 10001, read-only rootfs, `noexec` tmpfs,
  `cap_drop=ALL`, `no-new-privileges`, memory/CPU/PID/file-size limits, wall-clock timeouts and forced cleanup.
- Archives are repacked defensively (no links/devices, no `..`/absolute paths, size and file-count limits, generated
  tests may not overwrite repository files).
- Phase 1 (dependency install) can reach only PyPI/npm through an allow-list proxy on an internal network; npm runs with
  `--ignore-scripts`. Phase 2 (tests) runs with `--network none`.
- Commands are fixed templates baked into the images; the LLM only writes test files.
- Reports written by untrusted code are parsed with `defusedxml` and size limits; symlinked reports are ignored.

## Consequences
- An abuse suite (network, metadata service, rootfs writes, capabilities, environment secrets, fork bomb, memory) runs
  in CI under gVisor and locally under runc.
- Python packages may still run build hooks during installation (with network limited to the registries and no secrets);
  this residual risk is documented in the threat model.
