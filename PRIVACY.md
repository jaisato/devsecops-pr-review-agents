# Privacy notice (GitHub App "DevSecOps PR Review Agents")

**Controller:** the operator of this deployment (contact: open a private security advisory or the email in the GitHub profile of the maintainer).

## What is processed and why
| Data | Purpose | Legal basis (GDPR) |
|---|---|---|
| Pull request metadata (title, description, author login, SHAs) and the content of changed files | Produce the security review you asked for by installing the app | Art. 6(1)(b) / legitimate interest of the installing maintainer |
| Repository archive at the PR head/base | Run static analysis and generated tests inside an isolated sandbox for the duration of a job | same |
| Maintainer logins in approvals and commands | Human oversight and an auditable record of decisions | Art. 6(1)(f) |

No data is sold. Secrets detected in code are redacted before they leave the sandbox and before logging.

## Sub-processors
- Hetzner Online GmbH (Germany/Finland) - hosting.
- Google (Gemini API or Vertex AI, EU region when configured) - LLM inference; paid tier, prompts are not used for training.
- Langfuse GmbH (EU region) - agent traces. **Traces of public repositories are made publicly accessible** and linked from reviews; traces of private repositories are never public. When a repository is made private, its reviews disappear from the public dashboard at once; traces that were already published stay reachable through their (unguessable) links until the operator unpublishes or deletes them in Langfuse (their ids are recorded in the audit log for that purpose).
- GitHub (Microsoft) - the platform the app runs on.

## Retention
A daily job in the worker deletes data when its period ends; operators can preview it with `prreview purge --dry-run`
(periods are configurable with the `PRREVIEW_RETENTION_*` and `PRREVIEW_APPROVAL_TTL_DAYS` settings; the defaults
are listed here).

| Data | Kept for |
|---|---|
| Review runs and their findings (repository, PR number, commit SHAs, finding titles and locations, LLM cost) | 12 months |
| Copies of the changed files kept while a review runs (LangGraph checkpoints) | until the review ends (also when it fails); a review waiting for a maintainer's approval expires after 14 days and its copies are deleted |
| Webhook delivery ids (de-duplication) | 30 days |
| Finished queue jobs (their arguments include commenters' logins and `/ai-review` comment text) | 30 days |
| Installation records (account login) after the app is uninstalled | 30 days |
| Audit log (decisions with the logins of the maintainers who made them) | 24 months in the database. The application can only append to it; after 24 months the operator exports the entries to encrypted, access-restricted archive storage and deletes them from the database ([procedure](docs/runbooks/audit-anchoring.md#archival-after-the-retention-period)); archives are deleted by the storage's lifecycle rule. |
| Suppressed findings (`/ai-review dismiss`, with the maintainer's login) | until a maintainer asks for their removal |
| Repository archives in the sandbox | deleted at the end of each job |
| Database backups | 35 days, so deleted data also leaves the backups within 35 days |
| Error reports (self-hosted GlitchTip; no source code, request bodies, local variables or job arguments) | 30 days |
| Agent traces (Langfuse) | the retention configured for the Langfuse project |

Uninstalling the app stops all processing; ask for deletion of stored runs through the contact above.

## Your rights
Access, rectification, erasure, restriction and objection under the GDPR, and complaint to your supervisory authority.
