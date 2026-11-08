# Runbook: deploy and upgrade

First deployment order: **Terraform -> cloud-init checks -> Coolify -> secrets -> migrate -> GitHub
App webhook URL**. Plan about two hours. Placeholders: `<domain>`, `<app_ip>`, `<runner_ip>`
(from `terraform output`), admin user `ops`.

## 0. Prerequisites

- Hetzner Cloud project with a read/write API token; Object Storage credentials for backups.
- DNS zone for `<domain>`; administrator public IPs (`admin_cidrs`); an ed25519 SSH key.
- Release images on GHCR, published from a `v*` tag by the [release pipeline](#release-pipeline):
  `app`, `sandbox-runner`, `sandbox-tools`, `sandbox-python`, `sandbox-node` under
  `ghcr.io/jaisato/devsecops-pr-review-agents/`. Packages pushed from a private repository are
  private: make them public or give both VMs a pull credential ([GHCR access](#ghcr-access)).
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
`coolify-redis`, `coolify-realtime` and `coolify-proxy`, and the runner may not open connections to
it (the Hetzner firewall does not filter the private network):

```bash
systemctl is-active prreview-app-firewall          # active
sudo iptables -S INPUT | grep 10.0.1.3             # -A INPUT -s 10.0.1.3/32 -m conntrack --ctstate NEW -j DROP
sudo iptables -S DOCKER-USER | grep 10.0.1.3       # same rule for container ports (Coolify 8000/6001/6002)
```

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

All isolation checks must print `PASS` (one of them confirms that the app VM drops connections
from the runner). Pin sandbox image tags in `runner.env` for production.
With private GHCR packages, log in on the runner first ([GHCR access](#ghcr-access)); otherwise
`prreview-runner-preflight` stops with "cannot pull".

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

The compose file passes each secret only to the process that uses it: `api` gets the webhook
secret, `worker` the GitHub App private key and the LLM, Langfuse and sandbox secrets, `migrate`
only the database URL. A Vertex AI service-account file is mounted into `worker` only.
`PRREVIEW_ALLOWLIST_REQUEST_URL` and `PRREVIEW_SECURITY_CONTACT` are the dashboard's public links:
while the repository is private they must point to a page outsiders can open (see
`app.env.example`).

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

## Release pipeline

`.github/workflows/release.yml` runs for `v*` tags and manually (*Run workflow*, choosing the tag).
It first waits up to 30 minutes for a successful `ci` run of the tagged commit and fails without
one. Then, for each of the five images: build into the runner's local image store, scan that image
with Trivy (fails on fixable critical vulnerabilities), push it as `sha-<commit>` with BuildKit SBOM
and provenance attestations, check that the pushed layers are the scanned ones, sign and attest the
digest (public repository only, see below) and only then point `vX.Y.Z` and `latest` at that digest
(pre-release tags such as `v1.4.0-rc.1` leave `latest` alone). The job summary lists the digests.

1. Merge to `main` and wait for the green `ci` run of the merge commit: tag only such commits.
2. `git tag -s v1.4.0 <commit> && git push origin v1.4.0`. Never move or reuse a pushed tag.
3. With `COOLIFY_DEPLOY_ENABLED`, the `deploy` job deploys the tag once all images are published.

Settings -> Secrets and variables -> Actions (everything is off until the variables are set):

| Name | Kind | Effect |
| --- | --- | --- |
| `RELEASE_ENABLED` | variable `true` | Builds, scans and publishes the images; unset, the workflow skips every job. |
| `COOLIFY_DEPLOY_ENABLED` | variable `true` | Runs the `deploy` job for release tags. |
| `COOLIFY_DEPLOY_WEBHOOK` | `production` environment secret | `https://coolify.<domain>/api/v1/deploy?uuid=<resource-uuid>&force=false` |
| `COOLIFY_API_TOKEN` | `production` environment secret | Coolify API token with the **deploy** permission only. |
| `COOLIFY_SERVICE_UUID` | variable, optional | Deploy by digest: the job first sets `PRREVIEW_IMAGE_TAG=<tag>@<digest>` and `PRREVIEW_RELEASE=<tag>` through the Coolify API. Needs a token with **write** permission, which can change every resource of the team; leave it unset unless you accept that. |
| `ENABLE_SCORECARD` | variable `true` | OpenSSF Scorecard; only once the repository is public. |

Without `COOLIFY_SERVICE_UUID`, Coolify deploys its current `PRREVIEW_IMAGE_TAG`: `latest` follows
the newest release (moved only after the scan and the signature). To pin exactly, set
`PRREVIEW_IMAGE_TAG=<tag>@sha256:<digest>` in Coolify with the digest from the job summary.

The `production` environment cannot have required reviewers while the repository is private on
GitHub Pro (they need a public repository or GitHub Enterprise). Instead set **Deployment branches
and tags** to the tag pattern `v*`, so only release tags can read its secrets, and protect `v*`
tags with a ruleset (creation, update and deletion restricted to maintainers). Add required
reviewers once the repository is public.

Keyless Sigstore signatures are written to the public Rekor transparency log together with the
repository and workflow identity, and GitHub provenance attestations need a public repository on
personal plans. Both steps therefore run only when the event says the repository is public; private
releases keep the BuildKit SBOM and provenance attestations in the registry and the CycloneDX SBOM
artifacts of the run. Verification: [SECURITY.md](../../SECURITY.md#supply-chain).

## GHCR access

The app VM (Coolify pulls `app` as root) and the runner VM (root pulls `sandbox-runner` and the
sandbox images in `prreview-runner-preflight`) must be able to pull the images. Packages pushed
from a private repository are private. Choose one:

1. **Public packages** (possible while the repository stays private): GitHub -> profile ->
   Packages -> each of the five packages -> Package settings -> Change visibility -> Public.
   Anyone can then pull the images, which contain the application code, and a public package cannot
   be made private again.
2. **Private packages and a read-only pull credential on both VMs.** The Container registry
   accepts classic personal access tokens only: create one with just `read:packages` and an expiry,
   preferably for a dedicated machine account that has *Read* access to these five packages only
   (Package settings -> Manage access); a token of your own account can read all your packages.
   Log in as root on each VM, passing the token on stdin:

   ```bash
   read -rsp 'GHCR token: ' T && echo
   for ip in <app_ip> <runner_ip>; do
     printf '%s' "$T" | ssh "ops@$ip" 'sudo docker login ghcr.io -u <account> --password-stdin'
   done
   unset T
   ```

   The credential lives only in `/root/.docker/config.json` (mode 0600), used by the Docker CLI
   for pulls. Never put it into `runner.env` or another container environment (`sandbox-runner`
   reads `runner.env`); the gVisor sandboxes never see it. Root on the runner (a sandbox escape)
   could read it, which is why it must be read-only and limited to these packages. Rotate it with
   the other secrets ([secret-rotation.md](secret-rotation.md)) by logging in again.

## When the repository becomes public

1. Releases built afterwards are signed and attested automatically. Re-run the release for the
   current tag (*Run workflow* on the tag) to publish a signed digest of it.
2. Set `ENABLE_SCORECARD=true`.
3. Add required reviewers to the `production` environment.
4. Settings -> Code security: enable **Private vulnerability reporting** (SECURITY.md announces it),
   then set `PRREVIEW_SECURITY_CONTACT` to
   `https://github.com/jaisato/devsecops-pr-review-agents/security/advisories/new` and
   `PRREVIEW_ALLOWLIST_REQUEST_URL` to the issue form
   `https://github.com/jaisato/devsecops-pr-review-agents/issues/new?template=allowlist-request.yml`
   in Coolify, and redeploy.
5. The GitHub App's homepage (`url`) may now point at the repository instead of the dashboard
   ([github-app/README.md](../../github-app/README.md)).

## Upgrades

**Application.** Tag a release ([release pipeline](#release-pipeline)); the `deploy` job calls the
Coolify deploy webhook; Coolify pulls, runs `migrate`, then recreates `api` and `worker` (the worker
gets 2 minutes to finish running jobs). Before tagging a release with migrations, run **Back up
now** on the `postgres` backup schedule. Verify `/healthz`, GlitchTip and a test PR. Rollback: set
`PRREVIEW_IMAGE_TAG` to the previous tag (or `<tag>@<digest>`) and redeploy; migrations are
forward-only, so a schema rollback means a restore ([backup-restore.md](backup-restore.md)).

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
