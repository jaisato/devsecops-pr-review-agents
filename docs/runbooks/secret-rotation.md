# Runbook: secret rotation

Rotate every secret at least **every 90 days**, immediately when a person with access leaves, and
at once on suspected compromise (then together with [incident-response-cra.md](incident-response-cra.md)).
Generate secrets on a trusted workstation (`openssl rand -hex 32`), keep them only in the password
manager and in their target (Coolify locked variables, `runner.env`), never in tickets, chat or
shell history. Record each rotation (date, secret, operator) in the operations log.

App VM helpers (`ssh ops@<app_ip>`):

```bash
API=$(sudo docker ps -q --filter label=com.docker.compose.service=api | head -n1)
PROJECT=$(sudo docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$API")
svc() { sudo docker ps -aq --filter "label=com.docker.compose.project=$PROJECT" --filter "label=com.docker.compose.service=$1" | head -n1; }
PG=$(svc postgres)
```

| Secret | Location | Downtime |
| --- | --- | --- |
| GitHub App private key | GitHub App + Coolify `PRREVIEW_GITHUB_PRIVATE_KEY` | none (two keys can be active) |
| Webhook secret | GitHub App + Coolify `PRREVIEW_GITHUB_WEBHOOK_SECRET` | deliveries fail (401) for ~2 min, redeliver |
| Sandbox HMAC secret | Coolify `PRREVIEW_SANDBOX_SHARED_SECRET` + runner `runner.env` | sandbox jobs fail for ~2 min |
| Gemini API key | Google + Coolify `PRREVIEW_GOOGLE_API_KEY` | none |
| Langfuse keys | Langfuse + Coolify `PRREVIEW_LANGFUSE_*` | none |
| Database password | PostgreSQL role + Coolify `POSTGRES_PASSWORD`, `PRREVIEW_DATABASE_URL` | ~1 min |
| Also | GlitchTip DSN, Coolify API token, GHCR pull token, Object Storage keys, Hetzner API token, SMTP | none |

## GitHub App private key

1. GitHub App settings -> Private keys -> **Generate a private key** (the old one stays valid).
2. Convert and store it in Coolify, then redeploy the service:
   `awk 'NF {sub(/\r/, ""); printf "%s\\n", $0}' new-key.pem` -> `PRREVIEW_GITHUB_PRIVATE_KEY`.
3. Verify: open/update a test pull request; the check run appears (the worker minted an
   installation token with the new key). Watch GlitchTip for authentication errors.
4. Delete the old key in the GitHub App settings; securely delete the `.pem` files locally.

## Webhook secret

GitHub Apps have a single webhook secret, so deliveries sent between steps 1 and 2 fail.

1. Generate the secret; set it in the GitHub App (**Webhook secret**) and save.
2. Immediately set `PRREVIEW_GITHUB_WEBHOOK_SECRET` in Coolify and redeploy.
3. GitHub App -> Advanced -> Recent Deliveries: redeliver the failed deliveries (401). Delivery ids
   are deduplicated, so redelivery is safe.

## Sandbox HMAC secret

Both sides must match; the protocol does not accept two secrets.

1. Optional for a quiet switch: `sudo docker exec "$API" prreview kill-switch on` and wait until
   running reviews finish.
2. Runner (keeps the file mode 0600, never echoes the value):

   ```bash
   SECRET="$(openssl rand -hex 32)"     # on your workstation; store it in the password manager
   printf '%s\n' "$SECRET" | ssh ops@<runner_ip> "sudo sh -c 'read -r s; \
     sed -i \"s/^PRREVIEW_SANDBOX_SHARED_SECRET=.*/PRREVIEW_SANDBOX_SHARED_SECRET=\$s/\" /opt/prreview-runner/runner.env && \
     /usr/local/sbin/prreview-runner-preflight && cd /opt/prreview-runner && \
     docker compose up -d --force-recreate --wait sandbox-runner'"
   unset SECRET
   ```

3. Coolify: set `PRREVIEW_SANDBOX_SHARED_SECRET` to the same value and redeploy.
4. Verify on the runner (`sudo prreview-verify-runner-isolation`) and with a test PR, then
   `prreview kill-switch off`. Reviews that failed meanwhile can be re-run with `/ai-review rerun`.

## Gemini API key (or Vertex AI service account)

1. Google AI Studio / Google Cloud console: create a new key restricted to the Generative
   Language API (Vertex AI: a new service-account key, or better short-lived credentials).
2. Update `PRREVIEW_GOOGLE_API_KEY` (or the mounted credentials file) in Coolify and redeploy.
3. Verify a review end to end (Langfuse trace shows model calls), then delete the old key.

## Langfuse keys

Langfuse -> project settings -> API keys: create a new pair, update
`PRREVIEW_LANGFUSE_PUBLIC_KEY`/`PRREVIEW_LANGFUSE_SECRET_KEY`, redeploy, confirm new traces
arrive, then revoke the old pair.

## Database password

`POSTGRES_PASSWORD` only applies when the data directory is first created, so change the role
password in PostgreSQL first:

```bash
# Generate the value in the password manager (or `openssl rand -hex 32`) and paste it silently.
read -rsp 'New database password: ' NEW && echo
printf "ALTER ROLE prreview WITH PASSWORD '%s';\n" "$NEW" |
  sudo docker exec -i "$PG" psql -U prreview -d prreview -v ON_ERROR_STOP=1 -q
unset NEW
```

Then update `POSTGRES_PASSWORD` and `PRREVIEW_DATABASE_URL`
(`postgresql://prreview:<NEW>@postgres:5432/prreview`) in Coolify and redeploy. Existing
connections keep working until the redeploy; new ones need the new password. Run
**Back up now** on the backup schedule to confirm Coolify's backups still authenticate.

## Other secrets

- **GlitchTip DSN**: project settings -> Client keys: create a key, update `PRREVIEW_SENTRY_DSN`,
  redeploy, disable the old key. GlitchTip's own `SECRET_KEY` rotation logs everyone out.
- **Coolify API token** (GitHub Actions deploy): create a new token with the *deploy* permission,
  update the `COOLIFY_API_TOKEN` environment secret in GitHub, revoke the old token.
- **GHCR pull token** (only with private packages): create a new classic token with just
  `read:packages`, log in again as root on both VMs ([deploy.md](deploy.md#ghcr-access)), check a
  pull (`sudo systemctl reload prreview-runner` on the runner), revoke the old token.
- **Object Storage keys**: create new credentials in the Hetzner Console, update Coolify's S3
  storage (Validate) and `/etc/prreview/backup.env`, run a backup, delete the old credentials.
- **Hetzner API token**: create a new token in the Hetzner Console, update the password manager
  / CI secret used for Terraform, delete the old token.
- **SSH keys**: add the new ed25519 key to `~ops/.ssh/authorized_keys` on both VMs, test it, remove
  the old line, and update `ssh_public_key` in `terraform.tfvars` (applies to rebuilt VMs).
