# Runbook: backup and restore

## What is backed up

| Data | Mechanism | Frequency | Retention |
| --- | --- | --- | --- |
| App PostgreSQL `prreview` (installations, runs, findings, hash-chained `audit_log`, LangGraph checkpoints, Procrastinate queue) | Coolify scheduled backup -> Object Storage (`pg_dump` custom format) | hourly | 35 days (Coolify S3 retention + bucket lifecycle) |
| Same database, independent path | `/usr/local/sbin/prreview-backup-postgres` (cron 03:15 UTC) -> `fallback/postgres/prreview/*.sql.gz` + `.sha256` | daily | 35 days (bucket lifecycle) |
| GlitchTip PostgreSQL | Coolify scheduled backup | daily | 35 days |
| Coolify itself (resources, encrypted variables) | Coolify Settings -> Backup -> S3; `APP_KEY` from `/data/coolify/source/.env` in the password manager | daily | 35 days |
| Whole app VM disk | Hetzner automatic backups (`enable_backups`) | daily | last 7 |
| Runner VM | none: stateless, rebuilt from Terraform | - | - |

Dumps are snapshots: any full hour of the last 35 days can be restored ("PITR-style" with one-hour
granularity). Continuous WAL archiving (true point-in-time recovery, e.g. pgBackRest or WAL-G) is
not deployed; add it if an RPO below one hour is required.

## Targets

| Scenario | RPO | RTO |
| --- | --- | --- |
| Bad migration, logical corruption, accidental deletion | <= 1 h | <= 1 h |
| App VM lost (rebuild with Terraform + Coolify + restore) | <= 1 h (<= 24 h if only the fallback dump is usable) | <= 4 h |
| Runner VM lost | 0 (stateless) | <= 1 h |
| Object Storage location unavailable | no data loss (database intact); backups pause | - |

## Access to the backups

From the app VM (rclone is installed) or a workstation, with read credentials from the password
manager:

```bash
export AWS_ACCESS_KEY_ID='<access-key>' AWS_SECRET_ACCESS_KEY='<secret-key>'
export RCLONE_S3_PROVIDER=Other RCLONE_S3_ENV_AUTH=true RCLONE_S3_REGION=fsn1 \
       RCLONE_S3_ENDPOINT=https://fsn1.your-objectstorage.com
B='<bucket>'
rclone lsl ":s3:$B" | sort -k2,3 | tail -n 20             # newest objects (Coolify + fallback)
# AWS CLI alternative:
aws s3 ls "s3://$B/fallback/postgres/prreview/" --endpoint-url https://fsn1.your-objectstorage.com --region fsn1
```

## Restore drill (quarterly, and after every PostgreSQL major upgrade)

Restores the newest dump into a throw-away container without network access, then verifies it.

```bash
mkdir -p ~/restore && cd ~/restore
OBJ='fallback/postgres/prreview/prreview-<yyyymmddThhmmssZ>.sql.gz'   # or a Coolify dump
rclone copy ":s3:$B/$OBJ" . && rclone copy ":s3:$B/$OBJ.sha256" . && sha256sum -c ./*.sha256

PW="$(openssl rand -hex 16)"
sudo docker run -d --name prreview-restore-drill --network none \
  -e POSTGRES_USER=prreview -e POSTGRES_DB=prreview -e POSTGRES_PASSWORD="$PW" postgres:16-alpine
until sudo docker exec prreview-restore-drill pg_isready -U prreview -d prreview; do sleep 2; done

# Fallback dump (plain SQL, gzip):
gunzip -c ./*.sql.gz | sudo docker exec -i prreview-restore-drill psql -U prreview -d prreview -v ON_ERROR_STOP=1 -q
# Coolify dump (custom format) instead:
# sudo docker exec -i prreview-restore-drill pg_restore -U prreview -d prreview --no-owner --exit-on-error < ./<dump-file>

sudo docker exec prreview-restore-drill psql -U prreview -d prreview -c \
  "SELECT (SELECT count(*) FROM installations) AS installations, (SELECT count(*) FROM review_runs) AS runs,
          (SELECT count(*) FROM audit_log) AS audit_entries, (SELECT max(ts) FROM audit_log) AS last_audit_event;"
sudo docker run --rm --network container:prreview-restore-drill \
  -e PRREVIEW_DATABASE_URL="postgresql://prreview:$PW@127.0.0.1:5432/prreview" \
  ghcr.io/jaisato/devsecops-pr-review-agents/app:<current-tag> audit-verify   # ENTRYPOINT is prreview; "valid": true

sudo docker rm -f prreview-restore-drill && cd ~ && rm -rf ~/restore && unset PW
```

Record in the operations log: date, object restored, its timestamp (achieved RPO), elapsed time
(achieved RTO), row counts, `audit-verify` result, problems found. A failed drill is an incident
to fix before the next release.

## Production restore (same VM)

1. Stop writes: `PRREVIEW_KILL_SWITCH=true` in Coolify and stop `api` and `worker` (keep
   `postgres` running). See [kill-switch.md](kill-switch.md).
2. Take a safety copy of the current state, even if damaged:

   ```bash
   PG=$(for c in $(sudo docker ps -q --filter label=com.docker.compose.service=postgres); do
     [ "$(sudo docker exec "$c" printenv POSTGRES_DB)" = prreview ] && echo "$c"; done)
   sudo docker exec "$PG" pg_dump -U prreview -d prreview -Fc |
     sudo tee "/var/backups/prreview/pre-restore-$(date -u +%Y%m%dT%H%M%SZ).dump" >/dev/null
   ```

3. Recreate the database and load the chosen dump (fetched and verified as in the drill):

   ```bash
   sudo docker exec "$PG" psql -U prreview -d postgres -v ON_ERROR_STOP=1 \
     -c "DROP DATABASE prreview WITH (FORCE);" -c "CREATE DATABASE prreview OWNER prreview;"
   gunzip -c ./*.sql.gz | sudo docker exec -i "$PG" psql -U prreview -d prreview -v ON_ERROR_STOP=1 -q
   # or: sudo docker exec -i "$PG" pg_restore -U prreview -d prreview --no-owner --exit-on-error < ./<dump-file>
   ```

4. Redeploy the service in Coolify: `migrate` brings the schema to the deployed release, then `api`
   and `worker` start. Run `prreview audit-verify` in the `api` container.
5. Lift the kill switch, then redeliver webhooks missed during the outage (GitHub App -> Advanced
   -> Recent Deliveries) or ask maintainers to comment `/ai-review rerun`.
6. Document the incident, the restored point in time and the data lost since then.

## Full app VM loss

1. `terraform apply -replace=hcloud_server.app` (primary IPs keep the public addresses and DNS).
2. Coolify: either restore the Coolify instance backup (needs the saved `APP_KEY`) or recreate the
   resources from `infra/coolify` with secrets from the password manager
   ([deploy.md](deploy.md) steps 4-6, without deploying the app yet).
3. Deploy only `postgres`, restore the dump as above, then deploy the full service.
4. Alternatively restore the newest Hetzner server backup (Console -> server -> Backups); the disk
   image is crash-consistent and PostgreSQL recovers through WAL replay. Compare its age with the
   newest dump and pick the more recent consistent state.
