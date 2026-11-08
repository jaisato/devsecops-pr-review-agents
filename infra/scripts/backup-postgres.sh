#!/usr/bin/env bash
# Fallback PostgreSQL backup for the app VM: pg_dump | gzip -> Hetzner Object Storage (S3 API).
#
# The primary backup path is Coolify's scheduled S3 backup of the postgres component. This script
# is the independent second path (see docs/runbooks/backup-restore.md). It dumps from inside the
# postgres container (no published DB port, no DB password needed), verifies the dump, uploads it
# together with a .sha256 file and never prints credentials.
#
# Configuration (environment, or BACKUP_ENV_FILE - default /etc/prreview/backup.env, mode 0600):
#   S3_BUCKET              bucket name (required)
#   S3_ENDPOINT            e.g. https://fsn1.your-objectstorage.com (required)
#   S3_REGION              e.g. fsn1 (default: first label of the endpoint host)
#   S3_PREFIX              object key prefix (default: postgres/<PGDATABASE>)
#   AWS_ACCESS_KEY_ID      Object Storage access key (required)
#   AWS_SECRET_ACCESS_KEY  Object Storage secret key (required)
#   PGDATABASE / PGUSER    database and role to dump (default: prreview / prreview)
#   PG_CONTAINER           postgres container name (default: the single running container whose
#                          environment has POSTGRES_DB=<PGDATABASE>)
#   UPLOADER               aws | rclone | auto (default: auto = aws if installed, else rclone)
#   BACKUP_WORK_DIR        local staging directory (default: /var/backups/prreview)
#   RETENTION_DAYS         default 35. The bucket lifecycle rule is authoritative; with PRUNE=true
#                          and the rclone uploader, older objects under S3_PREFIX are also deleted.
#   HEALTHCHECK_URL        optional URL pinged (GET) after a successful run (dead-man's switch)
#
# Usage: sudo /usr/local/sbin/prreview-backup-postgres        (cron: /etc/cron.d/prreview-backup)
set -euo pipefail
# Never trace this script: the environment file contains credentials.
set +x
umask 077

log() { printf '%s backup-postgres: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }
die() {
  log "ERROR: $*"
  exit 1
}

BACKUP_ENV_FILE="${BACKUP_ENV_FILE:-/etc/prreview/backup.env}"
if [[ -r "$BACKUP_ENV_FILE" ]]; then
  set -a
  # shellcheck source=/dev/null
  . "$BACKUP_ENV_FILE"
  set +a
fi

PGDATABASE="${PGDATABASE:-prreview}"
PGUSER="${PGUSER:-prreview}"
S3_BUCKET="${S3_BUCKET:-}"
S3_ENDPOINT="${S3_ENDPOINT:-}"
S3_PREFIX="${S3_PREFIX:-postgres/$PGDATABASE}"
S3_PREFIX="${S3_PREFIX%/}"
UPLOADER="${UPLOADER:-auto}"
BACKUP_WORK_DIR="${BACKUP_WORK_DIR:-/var/backups/prreview}"
RETENTION_DAYS="${RETENTION_DAYS:-35}"
PRUNE="${PRUNE:-false}"
HEALTHCHECK_URL="${HEALTHCHECK_URL:-}"

[[ -n "$S3_BUCKET" ]] || die "S3_BUCKET is not set"
[[ "$S3_ENDPOINT" == https://* ]] || die "S3_ENDPOINT must be an https:// URL"
[[ -n "${AWS_ACCESS_KEY_ID:-}" && -n "${AWS_SECRET_ACCESS_KEY:-}" ]] || die "S3 credentials are not set"
[[ "$RETENTION_DAYS" =~ ^[0-9]+$ ]] || die "RETENTION_DAYS must be an integer"
endpoint_host="${S3_ENDPOINT#https://}"
endpoint_host="${endpoint_host%%/*}"
S3_REGION="${S3_REGION:-${endpoint_host%%.*}}"

command -v docker >/dev/null || die "docker is not installed"
command -v gzip >/dev/null || die "gzip is not installed"

if [[ "$UPLOADER" == "auto" ]]; then
  if command -v aws >/dev/null; then
    UPLOADER=aws
  elif command -v rclone >/dev/null; then
    UPLOADER=rclone
  else
    die "neither aws nor rclone is installed"
  fi
fi
case "$UPLOADER" in
  aws | rclone) command -v "$UPLOADER" >/dev/null || die "$UPLOADER is not installed" ;;
  *) die "UPLOADER must be aws, rclone or auto" ;;
esac

# One backup at a time.
exec 9>/run/lock/prreview-backup-postgres.lock
flock -n 9 || die "another backup is still running"

find_container() {
  local name env matches=()
  while IFS= read -r name; do
    # The environment includes secrets: keep it in memory, never print it.
    env="$(docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$name" 2>/dev/null)" || continue
    if grep -qx "POSTGRES_DB=$PGDATABASE" <<<"$env"; then
      matches+=("$name")
    fi
  done < <(docker ps --format '{{.Names}}')
  [[ ${#matches[@]} -eq 1 ]] || return 1
  printf '%s\n' "${matches[0]}"
}

PG_CONTAINER="${PG_CONTAINER:-}"
if [[ -z "$PG_CONTAINER" ]]; then
  PG_CONTAINER="$(find_container)" ||
    die "could not identify exactly one running postgres container with POSTGRES_DB=$PGDATABASE; set PG_CONTAINER"
fi
[[ "$(docker inspect --format '{{.State.Running}}' "$PG_CONTAINER" 2>/dev/null)" == "true" ]] ||
  die "container $PG_CONTAINER is not running"

mkdir -p "$BACKUP_WORK_DIR"
chmod 0700 "$BACKUP_WORK_DIR"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
name="${PGDATABASE}-${stamp}.sql.gz"
file="$BACKUP_WORK_DIR/$name"
key="$S3_PREFIX/$name"
cleanup() { rm -f -- "$file" "$file.sha256"; }
trap cleanup EXIT

log "dumping database $PGDATABASE from container $PG_CONTAINER"
docker exec "$PG_CONTAINER" pg_dump --username="$PGUSER" --dbname="$PGDATABASE" \
  --format=plain --no-owner --no-privileges | gzip -9 >"$file"

# A complete plain-format dump ends with this marker; its absence means a truncated dump.
gzip -t "$file" || die "gzip integrity check failed"
dump_tail="$(gzip -dc "$file" | tail -n 20)"
[[ "$dump_tail" == *"PostgreSQL database dump complete"* ]] ||
  die "dump is incomplete (completion marker missing)"
sha256sum "$file" | awk -v n="$name" '{print $1 "  " n}' >"$file.sha256"
size="$(stat -c %s "$file")"
log "dump verified ($size bytes), uploading to s3://$S3_BUCKET/$key with $UPLOADER"

case "$UPLOADER" in
  aws)
    # Hetzner Object Storage is S3-compatible; only send checksums when the API requires them.
    export AWS_REQUEST_CHECKSUM_CALCULATION="${AWS_REQUEST_CHECKSUM_CALCULATION:-when_required}"
    export AWS_RESPONSE_CHECKSUM_VALIDATION="${AWS_RESPONSE_CHECKSUM_VALIDATION:-when_required}"
    aws_s3=(aws s3 --endpoint-url "$S3_ENDPOINT" --region "$S3_REGION" --only-show-errors)
    "${aws_s3[@]}" cp "$file" "s3://$S3_BUCKET/$key"
    "${aws_s3[@]}" cp "$file.sha256" "s3://$S3_BUCKET/$key.sha256"
    ;;
  rclone)
    export RCLONE_S3_PROVIDER=Other RCLONE_S3_ENV_AUTH=true RCLONE_S3_ENDPOINT="$S3_ENDPOINT"
    export RCLONE_S3_REGION="$S3_REGION" RCLONE_S3_NO_CHECK_BUCKET=true RCLONE_S3_ACL=private
    rclone copyto "$file" ":s3:$S3_BUCKET/$key"
    rclone copyto "$file.sha256" ":s3:$S3_BUCKET/$key.sha256"
    if [[ "$PRUNE" == "true" ]]; then
      log "pruning objects older than ${RETENTION_DAYS}d under $S3_PREFIX/"
      rclone delete --min-age "${RETENTION_DAYS}d" ":s3:$S3_BUCKET/$S3_PREFIX/"
    fi
    ;;
esac

log "backup uploaded: s3://$S3_BUCKET/$key"
if [[ -n "$HEALTHCHECK_URL" ]]; then
  curl -fsS -m 10 --retry 3 -o /dev/null "$HEALTHCHECK_URL" || log "WARNING: healthcheck ping failed"
fi
