# Changelog

All notable changes to this project are documented in this file following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-11-10

### Added
- **Autonomous Multi-Agent DevSecOps PR Reviewer (`src/prreview/`):**
  - LangGraph orchestration pipeline combining deterministic static gates, specialist review agents (OWASP Top 10:2025, secrets, dependency diffing, logic & reliability), and evidence-gated synthesis.
  - Isolated gVisor (`runsc`) sandbox test execution with untrusted-input redaction, PoC verification, and prompt-injection containment.
  - Automatic dismissal of obsolete `REQUEST_CHANGES` reviews only upon complete, zero-finding re-reviews (`#8`).
  - EU Cyber Resilience Act (CRA) & EU AI Act Art. 15 robustness/auditability artifacts, offline evaluation harness (`evals/`), red-team corpus (`redteam/`), and full local Docker simulator (`docker-compose.dev.yml`).
  - Coolify / GlitchTip production manifests (`infra/coolify/`) and Dependabot guardrails (`bf0dd29`, `#9`).
