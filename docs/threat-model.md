# Threat model (STRIDE)

Scope: the public GitHub App, the worker, the sandbox runner VM and their data flows. Assets: GitHub App private key
and installation tokens, LLM/Langfuse keys, the integrity of published reviews, maintainers' trust (no spam, no false
critical alarms), the runner host, private repository code, the audit log, the operator's budget.

## Trust boundaries
1. GitHub -> api (internet, signed webhooks).
2. Pull request content -> agents (untrusted data inside prompts).
3. LLM output -> GitHub (untrusted output published under the app's identity).
4. worker -> runner (private network, signed jobs) and code execution inside containers.
5. Operators -> production (Coolify, SSH, secrets).

## Threats and mitigations

| STRIDE | Threat | Mitigation | Verified by |
|---|---|---|---|
| Spoofing | Forged webhooks | HMAC-SHA256 over the raw body, constant-time compare over bytes (non-ASCII signature headers are rejected, not a 500); an empty secret never verifies; deliveries de-duplicated | `test_walking_skeleton.py`, `test_sandbox_protocol.py`, `test_non_ascii_signature_header_is_rejected_instead_of_crashing` |
| Spoofing | Webhooks (approvals, `/ai-review` commands) forged with a published development secret | Settings default to `prod`, ship no default secrets and reject published placeholder values for the webhook and sandbox secrets outside `dev`/`test`; the api and worker refuse to start in `prod` without them | `test_settings_default_to_prod_and_reject_published_or_missing_secrets`, `test_webhooks_signed_with_the_old_default_secret_are_rejected` |
| Spoofing | A non-maintainer approves a critical review | Permission check (`write`/`maintain`/`admin`) at action time; `ghost` and bots rejected; denials audited | `test_full_flow_with_human_approval_via_check_run_button` |
| Spoofing | Forged/replayed jobs to the runner | HMAC over timestamp + body digest + archive digest, 5-minute window, replay cache, private network only | `test_request_signatures_and_replay_protection` |
| Tampering | Prompt injection makes the reviewer hide a vulnerability or approve | Spotlighting with nonces, closed schemas, no tools in LLM nodes, deterministic injection detector (CWE-1427 finding; when it fires, LLM dismissals of SAST hits are ignored), SAST defence in depth, evidence gate, bot never approves | red-team suite (`prreview redteam`) |
| Tampering | The PR manipulates test execution (conftest.py, pytest.ini, setup files) to fake or hide PoC results | Generated pytest runs use `--noconftest`, a neutral ini and no plugin autoload; a randomly named control test must pass or the whole run is untrusted; PoC evidence also requires a pass on the base branch | `test_repository_conftest_cannot_tamper_with_generated_tests`, `test_tampered_test_environment_yields_no_poc_evidence` |
| Tampering | The model "confirms" an unrelated SAST hit to escalate a finding to critical | Confirmations and merges require same file, nearby lines and the same weakness family | `test_explicit_relation_to_an_unrelated_finding_does_not_merge` |
| Tampering | A PR disables the reviewer through its own config | Config is read from the **base** branch only | `load_context` |
| Tampering | Stale approval applied to a newer pause; review of an outdated commit | Resume keyed by interrupt id checked against the checkpoint; head SHA re-checked before publishing | `test_stale_interrupt_id_is_rejected`, `test_new_push_supersedes_publication` |
| Tampering | Audit log edited, truncated or rewritten after an incident | Triggers block UPDATE/DELETE/TRUNCATE for roles that do not own the table; the SHA-256 hash chain (`prreview audit-verify`) detects in-place edits and deletions inside the chain; deleting the newest entries or recomputing the chain (possible for the table owner or a superuser) is detected only against signed anchors exported off the server (`prreview audit-anchor` on a schedule, `audit-verify --anchor`); least-privilege roles for api/worker in `docs/runbooks/audit-anchoring.md` | `test_audit_log_is_hash_chained_and_append_only`, `test_audit_anchors_detect_truncation_rewrites_and_survive_archival` |
| Tampering | Tar-slip / symlink tricks in repository archives or reports | Defensive repacking (regular files only, path normalisation, limits); symlinked reports ignored; defusedxml | `test_repack_*`, `test_read_regular_file_ignores_symlinks`, `test_junit_parser_resists_entity_expansion` |
| Repudiation | "The bot published this without approval" | Every decision (start, gate, approval request/answer, publication, commands) is in the hash-chained audit log with actor | audit tests |
| Information disclosure | Secrets in the diff end up in comments, logs, traces or LLM provider requests | Gitleaks findings are redacted inside the sandbox; secret-shaped values (provider tokens, keys, assignments to secret-like names, `.env`/`.npmrc` lines) are redacted in every prompt before it leaves the worker and in logs, Langfuse payloads and audit payloads (Langfuse payloads are first converted from models, dataclasses, messages and other objects to plain data, so raw diff patches are redacted too); a reflection guard removes full or partial echoes of secret literals from published text | `test_guardrails.py`, red-team `secret_exfil` cases, `test_langfuse_mask_redacts_secrets_inside_models_dataclasses_and_objects` |
| Information disclosure | Private code, prompts, webhook payloads or job arguments in error reports | GlitchTip events carry no frame locals and no request bodies; exception messages, log messages and breadcrumbs are redacted, log arguments, extras and breadcrumb data are dropped, Procrastinate job arguments are stripped from messages | `test_glitchtip_events_carry_no_frame_locals_payloads_or_job_arguments` |
| Information disclosure | Personal data and copies of private files kept longer than needed | Daily retention purge (runs and findings 12 months; delivery ids, finished queue jobs and uninstalled installations 30 days); checkpoints deleted when a run ends or fails and when an unanswered approval expires (14 days); audit log archived by an operator after 24 months (`PRIVACY.md`) | `test_retention_purge_deletes_personal_data_past_its_retention`, `test_stale_approval_expires_closes_its_check_run_and_purges_checkpoints` |
| Information disclosure | Exfiltration through markdown images/links in reviews | Sanitiser removes images and raw HTML (also unterminated syntax), external URLs are never echoed (host only), only allow-listed links, Jinja `finalize` sanitises every value and values inside code spans cannot break out | red-team `adversarial` mode, `test_guardrails.py` |
| Spoofing / DoS | Lost or duplicated work around webhook failures and concurrency | Delivery ids are released when dispatch fails so GitHub redeliveries are processed; per-installation advisory lock makes quota admission atomic | `test_failed_dispatch_releases_the_delivery_for_redelivery`, `test_concurrent_admissions_respect_the_daily_quota` |
| Information disclosure | Malicious tests read host secrets or cloud metadata | Runner VM holds no GitHub/LLM secrets; tests run with `--network none`; minimal environment | abuse suite |
| Information disclosure | Private code exposed through public traces | Public Langfuse links only for public repositories, decided from the signed webhook payload (unknown visibility fails closed to private); a `repository.privatized` webhook hides the repository's runs from the dashboard at once and records the ids of already published traces in the audit log, because the Langfuse SDK cannot unpublish them | `test_first_phase_trace_follows_the_repository_visibility`, `test_privatized_repository_disappears_from_the_dashboard` |
| Denial of service | Cost abuse (huge PRs, many installations, LLM loops) | Deny-by-default allow-list, daily quota per installation, size limits, per-review cost cap, monthly budget -> SAST-only (every metered LLM call counts, including retries and runs that fail), bounded repair loop, recursion limit | admission tests, `test_failed_review_bills_llm_usage_and_purges_checkpoints` |
| Denial of service | Memory exhaustion from unauthenticated webhook bodies or attacker-sized repository archives | `Content-Length` checked and webhook bodies streamed with a 10 MiB cap before HMAC verification; archives streamed with a 200 MiB cap from the pre-signed download URL (no credentials, no HTTP cache) | `test_declared_oversized_webhook_body_is_refused_before_reading`, `test_chunked_webhook_body_is_cut_off_at_the_cap`, `test_tarball_download_stops_reading_once_the_cap_is_exceeded` |
| Denial of service | A worker killed mid-review keeps the pull request's queue lock, so later reviews of that PR never run | Shutdown aborts running jobs before the container grace period ends (runs failed, check runs closed, locks released); a sweep every 5 minutes fails jobs whose worker stopped sending heartbeats; enqueue failures close their run instead of leaving it queued | `test_stalled_review_job_is_failed_and_its_lock_released`, `test_worker_shutdown_aborts_running_jobs_so_their_lock_is_released`, `test_enqueue_failure_closes_the_run_and_frees_its_quota_slot` |
| Denial of service | Fork bombs, memory bombs, infinite loops in tests | PID, memory, CPU, file-size limits, wall-clock timeouts, cleanup and janitor | abuse suite, OOM test |
| Elevation of privilege | Container escape from untrusted code | gVisor user-space kernel, non-root uid, `cap_drop=ALL`, `no-new-privileges`, read-only rootfs, dedicated VM | CI `sandbox` job (runsc) |
| Elevation of privilege | Code executed during dependency installation | npm `--ignore-scripts`; Python build hooks may run (residual risk): network limited to PyPI/npm through the proxy, no secrets, gVisor | documented residual risk |
| Elevation of privilege | Over-privileged GitHub App | Least-privilege permissions; no content write; no approvals | `github-app/manifest.json` |

## Residual risks and follow-ups
- Python packages can execute code at install time inside the sandbox (no secrets, egress limited to registries).
  Follow-up: wheel-only installs (`--only-binary :all:`) as an opt-in per repository.
- The allow-listed registries can be used as a covert channel by malicious code; nothing sensitive is reachable
  from the sandbox, so the impact is limited to data already in the PR.
- LLM provider and Langfuse are sub-processors; private repositories should use Vertex AI in an EU region.
- The `docker.sock` mount gives the runner process root-equivalent rights on the runner VM, which is why that VM is
  dedicated and holds no credentials.
- The compose deployments connect api, worker and migrations with one database role that owns `audit_log`, so the
  append-only triggers do not bind anyone holding `PRREVIEW_DATABASE_URL`. Until the role split in
  `docs/runbooks/audit-anchoring.md` is deployed, the hash chain alone cannot reveal a consistent rewrite; anchors
  reveal it, except for entries written after the newest anchor (anchor hourly to keep that window short).
- Langfuse traces published while a repository was public stay reachable through their links after it turns
  private until an operator unpublishes or deletes them (ids in the `repository_privatized` audit entry).
- Existing GitHub App registrations must also subscribe to `repository` events (the manifest only applies when the
  app is created) for privatisation to be noticed.
