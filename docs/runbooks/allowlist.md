# Runbook: installation allow-list and daily quotas

The App is public, but only allow-listed installations are reviewed. This keeps LLM costs,
sandbox load and abuse under control (and is the human oversight point for new users).

## How admission works

- Installing the App sends `installation.created`; the API stores the installation in
  `installations` with `allowlisted = false`, unless the account login is listed in
  `PRREVIEW_BOOTSTRAP_ALLOWLIST` (comma-separated, case-insensitive, applied when the installation
  is first seen).
- Each review request passes admission control in this order: global kill switch -> installation
  suspended or deleted -> not allow-listed -> repository paused (`/ai-review stop`) -> daily quota.
- **Daily quota**: `installations.daily_quota` review runs per installation and UTC day (reset at
  00:00 UTC), default `PRREVIEW_DEFAULT_DAILY_QUOTA=20`. Skipped and rejected runs do not count.
  Exhaustion is audited as `quota_exhausted`.
- **Monthly LLM budget** (`PRREVIEW_MONTHLY_LLM_BUDGET_USD`, all installations): once the
  month-to-date cost reaches it, reviews continue with static analysis only until the next month.
- Non-allow-listed users are pointed to `PRREVIEW_ALLOWLIST_REQUEST_URL` (the dashboard's *Request
  allowlisting* button). Its default, the issue form
  `https://github.com/jaisato/devsecops-pr-review-agents/issues/new?template=allowlist-request.yml`,
  opens for outsiders only once the repository is public; until then the setting points to the
  maintainer's public contact ([app.env.example](../../infra/coolify/app.env.example)) and requests
  arrive by e-mail.

Helpers on the app VM (`ssh ops@<app_ip>`):

```bash
API=$(sudo docker ps -q --filter label=com.docker.compose.service=api | head -n1)
PROJECT=$(sudo docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$API")
svc() { sudo docker ps -aq --filter "label=com.docker.compose.project=$PROJECT" --filter "label=com.docker.compose.service=$1" | head -n1; }
PG=$(svc postgres)
sql() { sudo docker exec -i "$PG" psql -U prreview -d prreview -v ON_ERROR_STOP=1 -P pager=off -c "$1"; }
```

## Handle an allow-list request

1. Triage the issue (label `allowlist`) or the e-mail request within two working days:
   - the requester is an owner/admin of the account (organization membership is public or the
     request comes from an org owner);
   - the App is already installed: `sql "SELECT id, account_login, created_at FROM installations WHERE lower(account_login) = lower('<login>');"`
   - the use case fits: open-source repositories preferred; for private repositories the requester
     confirmed that code is sent to the LLM provider and to Langfuse traces (private traces are
     never public);
   - expected volume fits the default quota; no abuse signals (brand-new account, mass
     installations, unrelated repositories).
2. Approve:

   ```bash
   sudo docker exec "$API" prreview allowlist <login-or-installation-id>             # default quota
   sudo docker exec "$API" prreview allowlist <login-or-installation-id> --quota 50  # custom quota
   ```

   `1 installation(s) updated` means done (audited as `allowlist_updated`, actor `operator`).
   `0 installation(s) updated` (exit code 1): the App is not installed for that account yet.
3. Reply on the issue with the quota and how to stop reviews (`/ai-review stop`), add the label
   `allowlist:approved` and close it. Rejections: explain briefly, close as *not planned*.

## Change, revoke, inspect

```bash
sudo docker exec "$API" prreview allowlist <login> --quota 5      # change the daily quota
sudo docker exec "$API" prreview allowlist <login> --remove       # revoke
sql "SELECT id, account_login, allowlisted, daily_quota, suspended, deleted_at FROM installations ORDER BY created_at DESC LIMIT 20;"
sql "SELECT id, account_login, created_at FROM installations WHERE NOT allowlisted AND deleted_at IS NULL ORDER BY created_at;"
sql "SELECT i.account_login, i.daily_quota, count(r.id) AS runs_today
     FROM installations i LEFT JOIN review_runs r ON r.installation_id = i.id
       AND r.created_at >= date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
       AND r.status NOT IN ('skipped', 'rejected')
     GROUP BY i.account_login, i.daily_quota ORDER BY runs_today DESC;"
sql "SELECT round(sum(cost_usd)::numeric, 2) AS usd_month_to_date FROM review_runs
     WHERE created_at >= date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';"
sql "SELECT ts, actor, event, payload FROM audit_log
     WHERE event IN ('allowlist_updated', 'quota_exhausted', 'installation_created', 'installation_deleted')
     ORDER BY id DESC LIMIT 20;"
```

Quota questions from users: a review that was not admitted because of the quota can be retried the
next UTC day with `/ai-review rerun`; raise the quota only for well-understood workloads.

## Abuse

Revoke first (`--remove`), then suspend so that the installation stays blocked even if someone
re-adds it to the allow-list by mistake. Suspension has no CLI; the SQL change is not written to the
audit log, so record it in the issue:

```bash
sql "UPDATE installations SET suspended = true, updated_at = now() WHERE lower(account_login) = lower('<login>');"
```

If the abuse continues, suspend the installation on GitHub as App owner
([kill-switch.md](kill-switch.md#7-revoke-github-access)). Prefer the CLI for every other change:
it writes the audit entry required for traceability.
