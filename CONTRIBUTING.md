# Contributing

1. `uv sync --all-extras && pre-commit install --hook-type pre-commit --hook-type commit-msg`; for the whole system
   on your machine (Docker, offline GitHub simulator) see [docs/local-development.md](docs/local-development.md):
   `make dev-up` and `make demo CASE=py-sqli-001`.
2. Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`, `ci:`, `security:`).
3. Before opening a PR: `make lint typecheck test-unit` (and `make test-integration test-docker` when touching
   persistence, the queue or the sandbox).
4. Changing a prompt? Bump its version in `src/prreview/llm/prompts.py` and run `make eval` + `make redteam`;
   attach the report diff to the PR.
5. Security-sensitive areas (sandbox, guardrails, evidence gate, approval flow) need tests that demonstrate the
   property being protected (see `tests/unit/test_evidence_gate.py` and `tests/integration/test_sandbox_docker.py`).
6. Releases: maintainers tag a `main` commit whose `ci` run is green (`git tag -s vX.Y.Z`); the release workflow refuses
   other commits, scans the images before pushing them and deploys only release tags
   (`docs/runbooks/deploy.md#release-pipeline`).

This repository reviews itself: the app is installed on it with `.github/devsecops-review.yml`.
