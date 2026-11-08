# Runbook: audit log anchoring, database roles and archival

The `audit_log` table is append-only (triggers block `UPDATE`, `DELETE` and `TRUNCATE`) and every entry carries
a SHA-256 hash of its content and of the previous entry. `prreview audit-verify` recomputes that chain. On its own
the chain only proves **internal consistency**:

| Change to the audit log | Detected by `audit-verify` | Detected with an external anchor |
| --- | --- | --- |
| An entry edited in place (hash not recomputed) | yes | yes |
| An entry deleted in the middle | yes | yes |
| The newest entries deleted (truncated tail) | **no** | yes, if the anchor is newer than the deleted entries |
| An entry edited and every later hash recomputed | **no** | yes, if the anchor is newer than the edited entry |
| Anything appended or rewritten after the newest anchor | no | **no** (anchor often to keep this window short) |

The triggers only bind roles that neither own `audit_log` nor are superusers: the owner can
`ALTER TABLE audit_log DISABLE TRIGGER ...` and a superuser can `SET session_replication_role = replica`. The
compose files give api, worker and migrate the same `PRREVIEW_DATABASE_URL`, normally the bootstrap superuser of
the PostgreSQL container (`POSTGRES_USER`), which owns every table. Until the
[role split](#least-privilege-database-roles) below is applied, anyone holding those credentials can rewrite
history consistently; anchors stored off the database server are what makes that detectable.

Shell helpers on the app VM (`ssh ops@<app_ip>`), as in the other runbooks:

```bash
API=$(sudo docker ps -q --filter label=com.docker.compose.service=api | head -n1)
PROJECT=$(sudo docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$API")
svc() { sudo docker ps -aq --filter "label=com.docker.compose.project=$PROJECT" --filter "label=com.docker.compose.service=$1" | head -n1; }
PG=$(svc postgres)
```

## Anchors

`prreview audit-anchor` verifies the chain and prints the chain head as JSON:

```json
{"created_at": "2026-11-08T03:00:00.123456+00:00", "entries": 1842, "hash": "4f1c...", "id": 1907,
 "signature": "9a0b...", "ts": "2026-11-08T02:58:41.020304+00:00", "version": 1}
```

`signature` is an HMAC-SHA256 over the other fields with `PRREVIEW_AUDIT_ANCHOR_KEY`. The key never goes into the
database; keep it out of the api/worker environment as well (pass it only to the anchoring command), so a
compromised application cannot forge anchors. With a key configured, `audit-verify` rejects unsigned anchors and
anchors whose signature does not match.

`prreview audit-verify --anchor <file-or-json>` (repeatable) fails (exit code 2) when the anchored entry is
missing, its hash differs, or the chain has fewer entries than the anchor recorded:

```json
{"entries": 1810, "valid": false, "anchors": [{"id": 1907, "result": "anchored entry 1907 is missing"}], ...}
```

### Generate the key (once)

```bash
openssl rand -hex 32 | sudo tee /root/prreview-audit-anchor.key >/dev/null
sudo chmod 600 /root/prreview-audit-anchor.key
```

Store a copy in the password manager: without it, existing signed anchors cannot be verified.

### Anchor on a schedule and store anchors off-box

Anchor at least hourly: the interval is the window in which tampering stays undetectable. Store anchors where the
database credentials cannot change them, for example:

- an S3-compatible bucket with **Object Lock in compliance mode** (retention longer than the audit log retention,
  for example 30 months) and credentials that can only `PutObject`; or
- a private Git repository the app VM can only push to (protected branch, no force-push, no deletion), ideally
  with signed commits.

Example `/usr/local/sbin/prreview-audit-anchor` on the app VM (run hourly from a systemd timer or cron):

```bash
#!/usr/bin/env bash
set -euo pipefail
API=$(docker ps -q --filter label=com.docker.compose.service=api | head -n1)
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
OUT="/var/lib/prreview/anchors/audit-anchor-$STAMP.json"
mkdir -p "$(dirname "$OUT")"
BOUNDARY_ARGS=()
[ -f /var/lib/prreview/anchors/boundary.json ] && \
  BOUNDARY_ARGS=(--from-anchor "$(cat /var/lib/prreview/anchors/boundary.json)")
docker exec -e PRREVIEW_AUDIT_ANCHOR_KEY="$(cat /root/prreview-audit-anchor.key)" "$API" \
  prreview audit-anchor "${BOUNDARY_ARGS[@]}" > "$OUT"
rclone copyto "$OUT" ":s3:<anchor-bucket>/anchors/$(basename "$OUT")"   # Object Lock bucket, rclone as in backup-restore.md
cp "$OUT" /var/lib/prreview/anchors/latest.json
```

`audit-anchor` refuses to anchor a broken chain (exit code 2): treat that as a security incident.

### Verify

During the [restore drill](backup-restore.md), after every incident and at least weekly, verify against the newest
anchor from the bucket (not from the app VM) plus a few older ones:

```bash
rclone copy ":s3:<anchor-bucket>/anchors/" ./anchors --max-age 8d
ARGS=(); for f in ./anchors/*.json; do ARGS+=(--anchor "$(cat "$f")"); done
sudo docker exec -e PRREVIEW_AUDIT_ANCHOR_KEY="$(cat /root/prreview-audit-anchor.key)" "$API" \
  prreview audit-verify "${ARGS[@]}"            # {"valid": true, "anchors": [{"id": ..., "result": "ok"}, ...]}
```

`archived` means the anchor predates the archival boundary (see below) and is covered by the archive itself.
Any other failure is evidence of tampering or of a restore to a point before the anchor: follow
[incident-response-cra.md](incident-response-cra.md) and keep the database, the anchors and the output.

## Least-privilege database roles

Run migrations with an owner role and the api/worker with an application role that owns nothing and may only
`SELECT` and `INSERT` on `audit_log`. Without ownership it cannot `DISABLE TRIGGER`, and without superuser rights it
cannot `SET session_replication_role`, so the triggers bind it and its credentials cannot rewrite the chain.

New deployment, as the bootstrap superuser (`sudo docker exec -it "$PG" psql -U prreview -d postgres`):

```sql
CREATE ROLE prreview_owner LOGIN PASSWORD '<owner-password>';
CREATE ROLE prreview_app LOGIN PASSWORD '<app-password>';   -- no SUPERUSER, CREATEDB or CREATEROLE (defaults)
CREATE DATABASE prreview OWNER prreview_owner;            -- PostgreSQL 15+: only the owner creates in "public"
\c prreview
ALTER DEFAULT PRIVILEGES FOR ROLE prreview_owner IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO prreview_app;
ALTER DEFAULT PRIVILEGES FOR ROLE prreview_owner IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO prreview_app;
```

Existing deployment: take a dump ([backup-restore.md](backup-restore.md)), create the roles and the database as
above, restore with `pg_restore --no-owner --role=prreview_owner` so every object belongs to `prreview_owner`, then
grant the existing objects:

```sql
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO prreview_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO prreview_app;
```

In both cases run `prreview migrate` as `prreview_owner` (Alembic, LangGraph and Procrastinate schemas) and then,
as `prreview_owner`, make the audit log append-only for the application:

```sql
REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM prreview_app;
SELECT privilege_type FROM information_schema.role_table_grants
 WHERE grantee = 'prreview_app' AND table_name = 'audit_log';   -- only INSERT and SELECT
```

Finally give each service its own `PRREVIEW_DATABASE_URL` (Coolify environment): `migrate` uses
`postgresql://prreview_owner:...@postgres:5432/prreview`, `api` and `worker` use
`postgresql://prreview_app:...@postgres:5432/prreview`. Keep the bootstrap superuser for administration only and
repeat the `REVOKE` check after every release that touches the schema. Operator commands that only read or purge
(`audit-verify`, `audit-anchor`, `purge`, `kill-switch`, `allowlist`) work with the application role; archival
(below) needs the owner.

## Archival after the retention period

The audit log stays in the database for 24 months (`PRREVIEW_RETENTION_AUDIT_DAYS`, see `PRIVACY.md`). The
daily retention job never deletes it; `prreview purge --dry-run` reports `audit_entries_due_for_archival`. Archive
those entries quarterly, as the owner role:

1. Find the boundary: `SELECT max(id) FROM audit_log WHERE ts < now() - interval '24 months';` -> `<N>`.
2. Anchor it (verifies the chain up to `<N>`; add `--from-anchor` with the previous boundary if there was one):

   ```bash
   sudo docker exec -e PRREVIEW_AUDIT_ANCHOR_KEY="$(cat /root/prreview-audit-anchor.key)" "$API" \
     prreview audit-anchor --id <N> > boundary-<date>.json
   ```

3. Export the entries with their hashes (the archive stays verifiable), encrypt them (age or gpg) and upload them
   with the boundary anchor to an access-restricted archive bucket whose lifecycle rule deletes archives when their
   retention ends (rclone configured as in [backup-restore.md](backup-restore.md)):

   ```bash
   sudo docker exec "$PG" psql -U prreview_owner -d prreview -c \
     "\copy (SELECT * FROM audit_log WHERE id <= <N> ORDER BY id) TO STDOUT WITH CSV HEADER" > audit-<date>.csv
   age -r <archive-recipient> -o audit-<date>.csv.age audit-<date>.csv && shred -u audit-<date>.csv
   rclone copy audit-<date>.csv.age ":s3:<archive-bucket>/audit/"
   rclone copy boundary-<date>.json ":s3:<archive-bucket>/audit/"
   ```

4. Delete the archived entries in one transaction, as the owner:

   ```bash
   sudo docker exec -i "$PG" psql -U prreview_owner -d prreview -v ON_ERROR_STOP=1 <<'SQL'
   BEGIN;
   ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update_delete;
   DELETE FROM audit_log WHERE id <= <N>;
   ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_update_delete;
   COMMIT;
   SQL
   ```

5. Verify from the new boundary and against the newest anchor, then make the boundary the default for the
   anchoring job (`/var/lib/prreview/anchors/boundary.json`):

   ```bash
   sudo docker exec -e PRREVIEW_AUDIT_ANCHOR_KEY="$(cat /root/prreview-audit-anchor.key)" "$API" \
     prreview audit-verify --from-anchor "$(cat boundary-<date>.json)" --anchor "$(cat latest.json)"
   ```

From now on `audit-verify` and `audit-anchor` need `--from-anchor` with the newest boundary: without it the chain
"does not start at genesis". Record the archival (who, when, boundary id) in the operations log.
