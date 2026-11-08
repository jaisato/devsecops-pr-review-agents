# ADR-0012: Dependency (SCA) and Trojan Source checks run in the worker

- Status: accepted

## Decision
Software composition analysis compares base and head lockfiles (requirements, package-lock, yarn, pnpm, poetry/uv,
Pipfile) and queries OSV.dev only for dependencies added or upgraded by the PR. Bidirectional-control characters and
mixed-script identifiers (CVE-2021-42574/42694) are detected on changed lines. Both only parse data, so they run in the
worker; SAST and secret scanning, which process whole files with complex parsers, run in the sandbox.

## Consequences
CRA-relevant supply-chain findings without network access in the sandbox; OSV outages degrade gracefully to a note.
