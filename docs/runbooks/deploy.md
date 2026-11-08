# Runbook: deploy and upgrade

First deployment order: **Terraform -> cloud-init checks -> Coolify -> secrets -> migrate -> GitHub
App webhook URL**. Plan about two hours. Placeholders: `<domain>`, `<app_ip>`, `<runner_ip>`
(from `terraform output`), admin user `ops`.

## 0. Prerequisites

- Hetzner Cloud project with a read/write API token; Object Storage credentials for backups.
- DNS zone for `<domain>`; administrator public IPs (`admin_cidrs`); an ed25519 SSH key.
- Images on GHCR (public packages): `app`, `sandbox-runner`, `sandbox-tools`, `sandbox-python`,
  `sandbox-node` under `ghcr.io/jaisato/devsecops-pr-review-agents/`.
- GitHub App registered (private key downloaded), Gemini API key (billing-enabled project) or a
  Vertex AI project, Langfuse Cloud (EU) project keys, an SMTP relay for GlitchTip.

## 1. Terraform

```bash
cd infra/terraform
cp terraform.tfvars.example terraform.tfvars      # domain, ssh_public_key, admin_cidrs, ...
export TF_VAR_hcloud_token='<token>'               # never commit; prefer a password manager
terraform init && terraform validate
terraform plan -out tfplan                         # review every resource before applying
terraform apply tfplan
terraform output dns_records                       # create the A/AAAA records now
terraform output ssh
```

## 2. cloud-init checks

Both VMs (the first boot may reboot once to activate a new kernel):

```bash
ssh ops@<app_ip>          # then repeat on ops@<runner_ip>
cloud-init status --wait --long                    # status: done, no errors
sudo tail -n 20 /var/log/prreview-bootstrap.log    # ends with "bootstrap finished"
sudo sshd -T | grep -E '^(permitrootlogin|passwordauthentication|pubkeyacceptedalgorithms) '
sudo fail2ban-client status sshd
chronyc tracking | grep -E 'Reference ID|System time'
sysctl kernel.unprivileged_bpf_disabled            # = 1
sudo docker info --format '{{.ServerVersion}} {{json .Runtimes}}'
```

App VM only: `sudo docker ps --format '{{.Names}}' | grep coolify` lists `coolify`, `coolify-db`,
`coolify-redis`, `coolify-realtime` and `coolify-proxy`.

Runner VM only:

```bash
sudo docker network inspect prreview-sandbox-egress --format '{{.Internal}} {{(index .IPAM.Config 0).Subnet}} {{(index .IPAM.Config 0).IPRange}}'   # true 172.30.0.0/24 172.30.0.128/25
sudo iptables -S PRREVIEW-RUNNER                   # 8081 only from 10.0.1.2, metadata dropped
systemctl is-enabled prreview-runner               # enabled (waits for runner.env)
```

## 3. Runner secret and start

Generate the HMAC secret on your workstation, store it in the password manager (it is also
`PRREVIEW_SANDBOX_SHARED_SECRET` in Coolify) and install `runner.env` without writing it to disk:

```bash
SECRET="$(openssl rand -hex 32)"
sed "s/^PRREVIEW_SANDBOX_SHARED_SECRET=.*/PRREVIEW_SANDBOX_SHARED_SECRET=$SECRET/" infra/runner/runner.env.example |
  ssh ops@<runner_ip> "sudo sh -c 'umask 077 && cat > /opt/prreview-runner/runner.env'"
ssh ops@<runner_ip> 'sudo systemctl start prreview-runner && sudo prreview-verify-runner-isolation'
```

All isolation checks must print `PASS`. Pin sandbox image tags in `runner.env` for production.

## 4. Coolify

Follow [infra/coolify/README.md](../../infra/coolify/README.md): first login through the SSH tunnel,
instance domain `coolify.<domain>`, S3 storage, project `prreview`, then GlitchTip and the Beszel
hub. Create the app service from `docker-compose.app.yml` but do not deploy it yet.

## 5. Secrets

Enter every variable of [infra/coolify/app.env.example](../../infra/coolify/app.env.example) in
Coolify (locked). Sources:

| Variable | Source |
| --- | --- |
| `PRREVIEW_GITHUB_APP_ID`, `..._PRIVATE_KEY`, `..._WEBHOOK_SECRET` | GitHub App settings (key as one line with `\n`) |
| `PRREVIEW_GOOGLE_API_KEY` | Google AI Studio / Google Cloud console |
| `PRREVIEW_LANGFUSE_PUBLIC_KEY`, `..._SECRET_KEY` | Langfuse project settings (EU region) |
| `PRREVIEW_SENTRY_DSN` | GlitchTip project `prreview` |
| `PRREVIEW_SANDBOX_SHARED_SECRET` | step 3 |
| `POSTGRES_PASSWORD`, `PRREVIEW_DATABASE_URL` | `openssl rand -hex 32`, same password in both |
| `PRREVIEW_SANDBOX_URL` | `terraform output -raw sandbox_url` |

## 6. Migrate and first deploy

Deploy the service in Coolify. `migrate` runs first; `api` and `worker` start only if it exits 0.

```bash
ssh ops@<app_ip>
API=$(sudo docker ps -q --filter label=com.docker.compose.service=api | head -n1)
PROJECT=$(sudo docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$API")
svc() { sudo docker ps -aq --filter "label=com.docker.compose.project=$PROJECT" --filter "label=com.docker.compose.service=$1" | head -n1; }
sudo docker logs "$(svc migrate)" | tail -n 3                # "migrations applied"
sudo docker exec "$API" prreview audit-verify      # {"valid": true, ...}
sudo docker exec "$API" python -c "import urllib.request as u; print(u.urlopen('http://10.0.1.3:8081/healthz', timeout=5).read())"
curl -fsS https://<domain>/healthz && curl -fsS https://<domain>/readyz
```

The runner health check must report `"runtime":"runsc"`.

## 7. GitHub App webhook URL

GitHub -> Settings -> Developer settings -> GitHub Apps -> the App:

- **Webhook URL** `https://<domain>/webhooks/github`, **Webhook secret** =
  `PRREVIEW_GITHUB_WEBHOOK_SECRET`, *Active*, SSL verification enabled.
- Permissions: Checks (read/write), Pull requests (read/write), Issues (read/write, comments),
  Contents (read), Metadata (read). Events: Pull request, Issue comment, Check run.
- Advanced -> Recent Deliveries: redeliver the `ping`; expect HTTP 202 (`pong`).
- Install the App on a test repository, allow-list it ([allowlist.md](allowlist.md)), open a pull
  request and confirm the check run, the review comment and the Langfuse trace.

## Upgrades

**Application.** CI pushes images and calls the Coolify deploy webhook; Coolify pulls, runs
`migrate`, then recreates `api` and `worker` (the worker gets 2 minutes to finish running jobs).
Before releases with migrations run **Back up now** on the `postgres` backup schedule. Verify
`/healthz`, GlitchTip and a test PR. Rollback: set `PRREVIEW_IMAGE_TAG` to the previous tag and
redeploy; migrations are forward-only, so a schema rollback means a restore
([backup-restore.md](backup-restore.md)).

**Runner** (stateless):

```bash
ssh ops@<runner_ip>
cd /opt/prreview-runner && sudo docker compose pull
sudo systemctl reload prreview-runner              # preflight, pulls sandbox images, recreates
sudo prreview-verify-runner-isolation
```

Pin the runner image by adding `RUNNER_IMAGE_TAG=<tag>` to `/opt/prreview-runner/.env` and the
sandbox images in `runner.env` (`PRREVIEW_RUNNER_IMAGE_*`); the reload pulls them.
Allow-list changes: update `infra/runner/squid.conf` through a pull request, copy it to
`/opt/prreview-runner/squid.conf`, `sudo docker compose restart egress-proxy`, verify.

**OS, Docker, gVisor.** unattended-upgrades installs Ubuntu security updates daily on both VMs.
The runner also updates Docker Engine and gVisor and reboots at 03:30 UTC when required. The app VM
never reboots on its own: when `/var/run/reboot-required` exists, plan a window, enable the kill
switch ([kill-switch.md](kill-switch.md)), `sudo reboot`, verify, disable the kill switch. Upgrade
Docker Engine on the app VM in the same kind of window:
`sudo apt-get install --only-upgrade docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin`.

**Coolify.** Read the release notes, back up Coolify (Settings -> Backup) and the databases, then
update from the dashboard. Afterwards `localhost` must still validate and all resources run.

**GlitchTip, Beszel, Squid, PostgreSQL images.** Bump the pinned tags in the compose files through
pull requests. Patch releases are routine; major versions need their release notes (GlitchTip:
<https://glitchtip.com/blog>; PostgreSQL majors need dump/restore).

**Terraform.** `terraform init -upgrade`, review the `.terraform.lock.hcl` diff, `terraform plan`
must show no unexpected changes, commit the lock file.
