# Security policy

## Reporting a vulnerability
Report vulnerabilities privately. Do not open public issues, discussions or pull requests for security problems.

- **While this repository is private** (now): e-mail the maintainer at the address shown on the GitHub profile
  [@jaisato](https://github.com/jaisato), subject `SECURITY: devsecops-pr-review-agents`, with the affected component,
  version or image digest, reproduction steps and impact. The deployed service links this contact from its dashboard.
- **Once the repository is public**, private vulnerability reporting will be enabled: then use
  [GitHub Security Advisories](https://github.com/jaisato/devsecops-pr-review-agents/security/advisories/new).
  E-mail keeps working.

- Acknowledgement within 3 working days, triage within 7 days.
- Coordinated disclosure: we agree a publication date with you (90 days by default).
- Actively exploited vulnerabilities are handled under the CRA reporting runbook
  (`docs/runbooks/incident-response-cra.md`): early warning within 24 hours.

## Scope
In scope: the GitHub App service, the sandbox runner and images, the container images published to GHCR and this
repository's code. Particularly interesting: sandbox escapes, prompt injection that changes published reviews,
webhook or approval spoofing, secret leakage, and audit-log tampering.

Out of scope: findings produced by the reviewer about *your* code (open a normal issue), volumetric DoS, and issues in
third-party services (report them to the vendor).

## Supported versions
Only the latest release (the newest `v*` tag) receives security fixes.

## Supply chain
Release images are built from `v*` tags whose CI passed, scanned with Trivy before they are pushed (no fixable critical
vulnerabilities) and carry BuildKit SBOM and provenance attestations; each release run also keeps CycloneDX SBOMs.
Keyless Sigstore signatures (public Rekor transparency log) and GitHub build-provenance attestations are only created
while this repository is public, so verification is available for releases built after it became public:

```bash
cosign verify ghcr.io/jaisato/devsecops-pr-review-agents/app:<version> \
  --certificate-identity-regexp '^https://github\.com/jaisato/devsecops-pr-review-agents/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/jaisato/devsecops-pr-review-agents/app:<version> --repo jaisato/devsecops-pr-review-agents
```
