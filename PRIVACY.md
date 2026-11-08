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
Review runs and findings: 12 months. Audit log: 24 months, then archived. Sandbox volumes: deleted at the end of each job.
Uninstalling the app stops all processing; ask for deletion of stored runs through the contact above.

## Your rights
Access, rectification, erasure, restriction and objection under the GDPR, and complaint to your supervisory authority.
