# ADR-0003: Opengrep and opengrep-rules instead of the Semgrep registry

- Status: accepted

## Context
The brief names Semgrep. Since December 2024 Semgrep-maintained rules are licensed under the Semgrep Rules
License v1.0, which forbids offering them as a service to third parties - which is exactly what a public GitHub App does.

## Decision
- Engine: Opengrep (LGPL-2.1 fork of Semgrep CE, rule-compatible), pinned to v1.33.1 and verified by SHA-256.
- Rules: `opengrep-rules` (pre-change community rules, LGPL-2.1 + Commons Clause: no selling - the app is free) plus
  our own rules in `sandbox_images/tools/rules/` (LLM prompt injection sinks, TLS verification, JWT verification).
- Only Python/JavaScript/TypeScript rule directories are loaded, and only for the languages present in the PR.

## Consequences
- Legally clean for a free public service; monetisation would require revisiting the Commons Clause.
- The engine is swappable: the parser accepts Semgrep-compatible JSON, so `semgrep` can be used for internal/self-hosted installs.
