# Coolify on the app VM

Coolify (self-hosted PaaS, bundled Traefik with Let's Encrypt) runs everything on the app VM. The
VM is provisioned by Terraform; Coolify itself is installed at first boot by cloud-init with the
official installer (`AUTOUPDATE=false`), unless `install_coolify = false`.

| Coolify resource | Source | Public URL | Notes |
| --- | --- | --- | --- |
| `prreview` app (service) | [`docker-compose.app.yml`](docker-compose.app.yml) | `https://<domain>` (api:8000) | `migrate` -> `api` + `worker`, PostgreSQL 16 |
| GlitchTip (service) | [`glitchtip.compose.yml`](glitchtip.compose.yml) | `https://errors.<domain>` (web:8000) | Error tracking (Sentry SDK DSN) |
| Beszel hub (service) | snippet below | `https://monitor.<domain>` (8090) | Agents on both VMs, private network |
| Coolify dashboard | installer | `https://coolify.<domain>` | Until configured: SSH tunnel only |

Docker bypasses ufw; the Hetzner firewall only opens 80/443 (and 22 for `admin_cidrs`), so never
use `ports:` in a resource - assign domains instead. Coolify's containers are named
`<service>-<resource-uuid>` (e.g. `api-l0k8...`); the runbooks find them with `docker ps`.

## 1. First login and instance settings

```bash
terraform -chdir=infra/terraform output -raw app_public_ipv4
ssh -N -L 8000:127.0.0.1:8000 -L 6001:127.0.0.1:6001 -L 6002:127.0.0.1:6002 ops@<app_ipv4>
# open http://localhost:8000 and create the admin account immediately (first user = owner)
```

1. Profile: enable two-factor authentication.
2. Settings -> General: instance domain `https://coolify.<domain>`, timezone UTC. Once it loads
   over HTTPS, stop using the tunnel (Coolify's realtime and terminal then go through Traefik).
3. Settings -> disable **Registration allowed**; keep auto-update off (upgrades follow
   [deploy.md](../../docs/runbooks/deploy.md#upgrades)).
4. Servers -> `localhost`: **Validate** must report *reachable and validated*. Coolify logs in as
   root over SSH from its own container; sshd permits root (key only) solely from loopback and the
   Docker address pool `172.16.0.0/12` (see `infra/cloud-init/app.yaml.tftpl`).
5. Notifications: configure e-mail (or another channel) for deployment and **backup failures**.
6. Keep `/data/coolify/source/.env` (contains `APP_KEY`, which encrypts every secret stored in
   Coolify) in your offline password manager, and enable Settings -> Backup (Coolify's own
   database) to the S3 storage from step 2.

## 2. S3 storage (Hetzner Object Storage)

Storages -> **+ Add**: endpoint `https://fsn1.your-objectstorage.com`, region `fsn1`, the backup
bucket (`terraform output backup_bucket` or created manually, see
[infra/terraform/README.md](../terraform/README.md#optional-backup-bucket-on-hetzner-object-storage)),
dedicated access/secret keys -> **Validate connection**. The bucket's lifecycle rule expires objects
after 35 days.

## 3. Project and the application stack

1. Projects -> **+ Add** `prreview`, environment `production`.
2. **+ New -> Docker Compose Empty**, destination `localhost`, paste
   [`docker-compose.app.yml`](docker-compose.app.yml). Add `exclude_from_hc: true` to the
   `migrate` service in Coolify's editor (one-shot container; plain `docker compose` rejects this
   Coolify-only key, so the repository file does not contain it).
   *Alternative:* a Git-based application with build pack **Docker Compose** and compose location
   `/infra/coolify/docker-compose.app.yml`. The service route is preferred because Coolify's
   scheduled backups support databases inside services.
3. **Environment Variables**: fill in every variable from [`app.env.example`](app.env.example) and
   mark secrets as locked. The compose file hands each variable only to the processes that read it:
   the internet-facing `api` never receives the GitHub App private key or the LLM, Langfuse and
   sandbox credentials (`worker` only), and `migrate` only gets the database URL and runtime
   settings. Generate secrets locally, never in shared terminals:

   ```bash
   openssl rand -hex 32   # POSTGRES_PASSWORD (also inside PRREVIEW_DATABASE_URL)
   openssl rand -hex 32   # PRREVIEW_SANDBOX_SHARED_SECRET (same value in the runner's runner.env)
   openssl rand -hex 32   # PRREVIEW_GITHUB_WEBHOOK_SECRET (same value in the GitHub App)
   awk 'NF {sub(/\r/, ""); printf "%s\\n", $0}' app-private-key.pem   # PRREVIEW_GITHUB_PRIVATE_KEY
   ```

4. **Domains**: service `api` -> `https://<domain>:8000` (the port tells Traefik the container
   port; clients use 443). Leave every other service without a domain.
5. **Deploy**, then check: `curl -fsS https://<domain>/healthz` and `https://<domain>/readyz`.
6. Images come from GHCR. Packages published from the private repository are private: make them
   public or log in as root on both VMs with a read-only pull credential, never stored in a
   container environment ([deploy.md](../../docs/runbooks/deploy.md#ghcr-access)).

## 4. Scheduled PostgreSQL backups (35-day retention)

In the service, open the `postgres` component -> **Backups** -> **+ Add**:

| Setting | Value |
| --- | --- |
| Frequency | `0 * * * *` (hourly; RPO <= 1 h) |
| Databases | Specific: `prreview` |
| S3 | the storage from step 2, **Enable S3** |
| Local retention | 48 backups / 2 days |
| S3 retention | **Days to keep: 35** |

Save, run **Back up now** and check the execution (status *Success*, size > 0, S3 upload OK).
Repeat for GlitchTip's `postgres` with a daily schedule. The independent fallback
(`/usr/local/sbin/prreview-backup-postgres`, cron 03:15 UTC) is enabled by creating
`/etc/prreview/backup.env` from `/etc/prreview/backup.env.example` (root, mode 0600). Restore drills:
[backup-restore.md](../../docs/runbooks/backup-restore.md).

## 5. GitHub Actions deploy webhook

1. Keys & Tokens -> **API tokens**: create `github-actions-deploy` with the **deploy** permission only.
2. The resource's **Webhooks** page shows the deploy URL
   (`https://coolify.<domain>/api/v1/deploy?uuid=<resource-uuid>&force=false`).
3. GitHub -> repository -> Settings -> Environments -> `production`: **Deployment branches and
   tags** limited to the tag pattern `v*`, secrets `COOLIFY_API_TOKEN` and `COOLIFY_DEPLOY_WEBHOOK`.
   Required reviewers are not available for private repositories on GitHub Pro; add them once the
   repository is public. Then set the repository variable `COOLIFY_DEPLOY_ENABLED=true`.
4. For each release tag, once every image is scanned, pushed and tagged, the `deploy` job of
   `.github/workflows/release.yml` fails early if a secret is missing, then calls:

   ```bash
   curl --fail-with-body -sS --proto '=https' -H "Authorization: Bearer ${COOLIFY_API_TOKEN}" "${COOLIFY_DEPLOY_WEBHOOK}"
   ```

   Coolify pulls the images, runs `migrate`, then restarts `api` and `worker`, using its current
   `PRREVIEW_IMAGE_TAG` (`latest` follows the newest release). To deploy by digest, set
   `PRREVIEW_IMAGE_TAG=<tag>@sha256:<digest>` (digest in the release job summary), or let the job
   set it through the API with the optional `COOLIFY_SERVICE_UUID` variable (the token then needs
   the **write** permission, see [deploy.md](../../docs/runbooks/deploy.md#release-pipeline)).
   Optionally restrict API access by source IP in Coolify's settings.

## 6. GlitchTip

1. **+ New -> Docker Compose Empty**, paste [`glitchtip.compose.yml`](glitchtip.compose.yml) and add
   `exclude_from_hc: true` to `migrate` in Coolify's editor.
2. Variables: `GLITCHTIP_HOSTNAME=errors.<domain>`, `GLITCHTIP_SECRET_KEY` and
   `GLITCHTIP_DB_PASSWORD` (`openssl rand -hex 32`), `GLITCHTIP_FROM_EMAIL`, `GLITCHTIP_EMAIL_URL`
   (SMTP relay, secret).
3. Domain: service `web` -> `https://errors.<domain>:8000`. Deploy.
4. Register the first account right away (it becomes the admin; later sign-ups are disabled),
   create the organization and a project `prreview` (Python), copy its DSN into
   `PRREVIEW_SENTRY_DSN` of the app and redeploy the app.
5. Add an uptime monitor for `https://<domain>/healthz` and alert recipients.

## 7. Beszel hub and agents

Hub: **+ New -> Docker Compose Empty** with the pinned image, domain `https://monitor.<domain>:8090`:

```yaml
services:
  beszel:
    image: henrygd/beszel:0.21.1
    restart: unless-stopped
    environment:
      APP_URL: https://monitor.example.com
    volumes:
      - beszel-data:/beszel_data
volumes:
  beszel-data:
```

Open the hub right after deploying and create the admin account. Then **Add system** twice:
`app` -> host `10.0.1.2`, port `45876`; `runner` -> host `10.0.1.3`, port `45876`. Copy the hub
public key shown in the dialog and start the agents that cloud-init prepared on both VMs:

```bash
KEY='ssh-ed25519 AAAA...'   # hub public key from the "Add system" dialog
for ip in <app_public_ipv4> <runner_public_ipv4>; do   # terraform output
  ssh "ops@$ip" "sudo sed -i 's|^KEY=.*|KEY=\"$KEY\"|' /opt/beszel-agent/.env &&
    sudo docker compose -f /opt/beszel-agent/compose.yaml up -d"
done
```

Also set `beszel_agent_key` in `terraform.tfvars` so rebuilt VMs start their agent automatically.
Agents listen on the private IPs only (runner: host firewall allows the app VM only); the runner
agent has no access to `docker.sock` by design. Configure alerts: status down, CPU > 80 % for
10 min, memory > 85 %, disk > 80 %.
