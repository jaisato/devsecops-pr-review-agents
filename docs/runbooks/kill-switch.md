# Runbook: kill switches

Stop automated reviews when they may cause harm: suspected prompt-injection campaign, sandbox
escape, abusive or wrong output, LLM cost runaway, compromised credentials, legal request, or any
incident ([incident-response-cra.md](incident-response-cra.md)). Act first, investigate second:
every switch below is reversible.

| Level | Scope | Who | Effect |
| --- | --- | --- | --- |
| 1 | One repository | Repository maintainer | New reviews of that repository are skipped |
| 2 | One installation | Operator | Installation no longer admitted |
| 3 | Global (soft, database) | Operator | All new and queued reviews skipped, nothing is published; no redeploy |
| 4 | Global (hard, environment) | Operator | Same as 3, independent of the database |
| 5 | In-flight work | Operator | Worker stopped: no LLM calls, no sandbox jobs |
| 6 | Code execution | Operator | Runner unreachable: no untrusted code runs |
| 7 | GitHub access | GitHub App owner | No webhooks, no tokens for installations |
| 8 | LLM spend | Account owner | LLM calls fail; budget cap forces static-only mode |

Shell helpers on the app VM (`ssh ops@<app_ip>`):

```bash
API=$(sudo docker ps -q --filter label=com.docker.compose.service=api | head -n1)
PROJECT=$(sudo docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$API")
svc() { sudo docker ps -aq --filter "label=com.docker.compose.project=$PROJECT" --filter "label=com.docker.compose.service=$1" | head -n1; }
WORKER=$(svc worker)
```

## 1. Repository: `/ai-review stop`

A maintainer (write access or higher) comments on any pull request of the repository:

```text
/ai-review stop
```

The bot confirms; the event is audited as `repo_paused`. Resume with `/ai-review start`.

## 2. Installation

```bash
sudo docker exec "$API" prreview allowlist <github-login-or-installation-id> --remove
```

Audited as `allowlist_updated`. Re-enable with the same command without `--remove`
([allowlist.md](allowlist.md)).

## 3. Global soft switch (fastest, audited)

```bash
sudo docker exec "$API" prreview kill-switch on
sudo docker exec "$API" prreview kill-switch status     # {"enabled": true}
```

Admission rejects new reviews, the worker skips queued ones and the synthesizer publishes nothing.
Audited as `kill_switch`. Off: `prreview kill-switch off`.

## 4. Global hard switch

Coolify -> `prreview` service -> Environment Variables -> `PRREVIEW_KILL_SWITCH=true` ->
**Redeploy**. Use it when the database is unavailable or untrusted, or to keep the switch on
across a restore. Revert to `false` and redeploy to resume.

## 5. Stop in-flight work

```bash
sudo docker stop -t 120 "$WORKER"                       # or Coolify: stop the worker service
```

On `SIGTERM` the worker stops fetching jobs and gives running reviews `PRREVIEW_WORKER_SHUTDOWN_TIMEOUT_S`
(default 90 s, keep it below the stop timeout) to finish. Reviews still running are then cancelled: their runs are
marked `failed`, their check runs show "Review interrupted" and their queue locks are released, so a later push,
check re-run or `/ai-review rerun` reviews the pull request again. If the worker is killed instead (`docker kill`,
OOM, host crash), the maintenance sweep fails the lost jobs and releases their locks once the dead worker has
sent no heartbeat for `PRREVIEW_STALLED_JOB_AFTER_S` (default 10 minutes).

Queued jobs stay in PostgreSQL (`procrastinate_jobs`) and are skipped while level 3 or 4 is on.
Restart the worker from Coolify (or redeploy) when resolved.

## 6. Cut the runner

From your workstation, pick the strongest option the situation needs:

```bash
ssh ops@<runner_ip> 'sudo systemctl stop prreview-runner'          # stops sandbox-runner + proxy
ssh ops@<runner_ip> 'sudo docker ps -q --filter label=prreview.sandbox | xargs -r sudo docker rm -f'
hcloud server detach-from-network --network <name_prefix>-net <name_prefix>-runner   # isolate
hcloud server poweroff <name_prefix>-runner                                      # last resort
```

For a suspected sandbox escape, snapshot before powering off (evidence):
`hcloud server create-image --type snapshot --description "incident-<id>" <name_prefix>-runner`.
Do not reuse a compromised runner: rebuild it with `terraform apply -replace=hcloud_server.runner`
and a new HMAC secret ([secret-rotation.md](secret-rotation.md)).

## 7. Revoke GitHub access

- GitHub App settings -> General -> Webhook: uncheck **Active** (stops all deliveries).
- Suspend one installation (App owner, JWT auth):
  `PUT https://api.github.com/app/installations/<installation_id>/suspended` (lift with `DELETE`).
  Account owners can also suspend or uninstall the App themselves.
- Credential compromise: generate a new private key and delete the old one in the App settings.
  Installation tokens already issued stay valid for up to one hour.

## 8. Stop LLM spend

Revoke or restrict the Gemini API key in Google AI Studio / Google Cloud console, or lower
`PRREVIEW_MONTHLY_LLM_BUDGET_USD` and redeploy (reviews degrade to static analysis only once the
monthly spend reaches the budget).

## Verify and communicate

```bash
sudo docker exec "$API" prreview kill-switch status
sudo docker exec "$API" sh -c 'echo "$PRREVIEW_KILL_SWITCH"'
curl -fsS https://<domain>/readyz
```

Open or update a test pull request: no review must be published. Record who switched what and
when in the incident log. If installations are affected for more than a short maintenance,
announce it in the repository (README banner or pinned issue).

## Resume

Reverse order: restore GitHub access, runner (`sudo systemctl start prreview-runner` and
`sudo prreview-verify-runner-isolation`), worker, then `prreview kill-switch off` and/or
`PRREVIEW_KILL_SWITCH=false`. Watch GlitchTip, Langfuse and the first reviews closely.
