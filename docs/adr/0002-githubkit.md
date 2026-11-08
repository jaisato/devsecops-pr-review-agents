# ADR-0002: githubkit as the GitHub client (Python equivalent of Octokit)

- Status: accepted

## Decision
Use `githubkit` with `AppInstallationAuthStrategy` (token minting and refresh handled by the library) behind a
small `GitHubGateway` protocol. Webhook signatures are verified with our own 10-line HMAC-SHA256 helper
(constant-time comparison), cross-checked against `githubkit.webhooks.sign` in tests.

## Consequences
- The gateway protocol has an in-memory implementation (`FakeGitHub`) that synthesises GitHub-compatible patches and
  tarballs; it powers the end-to-end tests, the benchmark and the red-team suite.
- Only the raw REST calls we need are used (`arequest`), which keeps the surface small and easy to audit.
