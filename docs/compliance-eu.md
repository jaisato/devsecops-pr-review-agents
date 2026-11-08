# EU regulatory mapping (compliance by design)

> Status of the law as checked on 2026-11-07. This is an engineering mapping, not legal advice; verify dates and
> obligations against the Official Journal and national authority guidance before relying on them.

## Classification
- **EU AI Act**: an AI system that reviews source code is not an Annex III high-risk system. The obligations below
  are applied **voluntarily** as engineering practice, because they are what high-risk providers must build
  (Annex III obligations now apply from 2 December 2027 after the Digital Omnibus; the source brief assumed August 2026).
  Article 50 transparency duties have applied since 2 August 2026 and are relevant here (AI-generated content).
- **Cyber Resilience Act (CRA)**: the app is a service, but this repository ships software (container images) and the
  project follows the CRA's essential requirements for products with digital elements. Reporting obligations apply from
  11 September 2026; the rest from 11 December 2027.
- **GDPR**: commit authors, logins and code may contain personal data; the operator is the controller for the service.

## EU AI Act

| Article | Requirement (summary) | Implementation | Evidence |
|---|---|---|---|
| Art. 9 risk management | Identify, evaluate and mitigate risks continuously | Threat model, evidence-gated severity, budget and quota limits, nightly benchmark and red team | `docs/threat-model.md`, `evals/`, `redteam/` |
| Art. 10 data governance | Representative, documented evaluation data | Handcrafted, licence-clean benchmark (Python/JS/TS, vulnerable and clean PRs, CWE labels) with documented construction | `evals/datasets/`, `docs/evaluation.md` |
| Art. 11 technical documentation | Describe the system, its logic and limits | README, architecture, ADRs, prompts versioned in code | `docs/` |
| Art. 12 record keeping | Automatic, tamper-evident logs over the lifetime | Hash-chained append-only `audit_log` (triggers block UPDATE/DELETE/TRUNCATE for non-owner roles), signed chain-head anchors stored off the database server so truncation and recomputed chains are detected, Langfuse traces per run, prompt versions and models in each review's metadata | `persistence/audit.py`, `prreview audit-anchor`, `prreview audit-verify --anchor`, `docs/runbooks/audit-anchoring.md` |
| Art. 13 transparency to deployers | Instructions, capabilities, limitations | Review footer, dashboard, `needs verification` labels, evidence types shown per finding | `github/templates/` |
| Art. 14 human oversight | Ability to understand, override and stop | Approval gate before critical/REQUEST_CHANGES publication (Check Run buttons, `/ai-review` commands), downgrade/discard, per-repository stop, global kill switch, bot never approves PRs | `graph/nodes/approval.py`, `docs/runbooks/kill-switch.md` |
| Art. 15 accuracy, robustness, cybersecurity | Declared accuracy, resilience to manipulation | Published precision/recall/critical-FP metrics vs baselines, red-team attack success rate (incl. compromised-model mode), spotlighting, deterministic injection detector, closed schemas, output sanitisation and reflection guard, tamper-evident test execution (control test, isolated pytest), gVisor sandbox | `evals/reports/`, `redteam/reports/`, ADR-0005, ADR-0011 |
| Art. 50 transparency of AI-generated content | Disclose and mark AI-generated content in machine-readable form | Every review states it is AI-generated and embeds a machine-readable `prreview:meta` marker (generator, version, models, prompt versions, run id) | `github/render.py` |

## Cyber Resilience Act (Annex I and reporting)

| Requirement | Implementation |
|---|---|
| Secure by design and default | Least-privilege GitHub App, deny-by-default installations, non-root images, read-only sandboxes, security headers, strict checkpoint deserialisation |
| No known exploitable vulnerabilities at release | Trivy gate on images (fail on critical), OSV-Scanner on `uv.lock`, Dependabot for Python, Actions and Docker |
| Vulnerability handling and SBOM | CycloneDX SBOM per image (Trivy scan before any tag is pushed); keyless Sigstore signatures and build-provenance attestations once the repository is public (gated on visibility); `SECURITY.md` with coordinated disclosure |
| Security updates | Automated dependency updates and image rebuilds; pinned action SHAs; OpenSSF Scorecard |
| Reporting (from 11 Sep 2026) | Early warning within 24 h of awareness of an actively exploited vulnerability, notification within 72 h, final report within 14 days of a fix; severe incidents 24 h / 72 h / 1 month | `docs/runbooks/incident-response-cra.md` |
| Supply chain of reviewed code | SCA on dependency changes in every PR (OSV.dev), Trojan Source detection, secrets scanning | `tools/osv.py`, `tools/trojan_source.py`, `tools/gitleaks.py` |

## GDPR
- Data minimisation: only changed files and the PR metadata needed for the review are processed; full archives exist
  only in the sandbox for the duration of a job.
- Sub-processors: LLM provider (Gemini API, or Vertex AI in `europe-west4` for EU residency), Langfuse Cloud (EU),
  Hetzner (EU). Paid API tiers are used so prompts are not used for model training.
- Retention, enforced by a daily worker job (`prreview purge --dry-run` previews it; periods are
  `PRREVIEW_RETENTION_*` settings): review runs and findings 12 months; webhook delivery ids, finished queue jobs
  (which hold commenters' logins and command text) and records of uninstalled installations 30 days; LangGraph
  checkpoints (file contents) deleted when a run ends or fails, and runs awaiting approval expire after 14 days;
  backups 35 days; GlitchTip 30 days; Langfuse per project retention. The audit log stays 24 months in the database:
  the application cannot delete it, the job reports entries past the period and an operator exports, anchors and
  removes them with the owner role (`docs/runbooks/audit-anchoring.md`).
- Public trace links only for public repositories; when a repository is made private (`repository.privatized`
  webhook) its runs leave the public dashboard at once and the ids of already published traces are written to the
  audit log so the operator can unpublish them (the Langfuse SDK cannot).
- Data subject requests and contact: see `PRIVACY.md`.
