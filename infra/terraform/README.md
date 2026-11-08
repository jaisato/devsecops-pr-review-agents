# Hetzner Cloud infrastructure (Terraform)

Provisions the production footprint of the DevSecOps multi-agent PR reviewer in Hetzner's EU
`eu-central` network zone. Nothing here stores application secrets: those live in Coolify (app VM)
and in `/opt/prreview-runner/runner.env` (runner VM), both installed by an operator.

| Resource | Purpose |
| --- | --- |
| `hcloud_network` + `hcloud_network_subnet` | Private network `10.0.0.0/16`, cloud subnet `10.0.1.0/24` (`eu-central`). |
| `hcloud_server.app` (`cx33`, 10.0.1.2) | Coolify + Traefik/Let's Encrypt, `api`, `worker`, `migrate`, PostgreSQL 16, GlitchTip, Beszel hub. |
| `hcloud_server.runner` (`cx23`, 10.0.1.3) | Docker + gVisor (`runsc`), `sandbox-runner` (8081, private only), Squid egress proxy. No GitHub/LLM credentials. |
| `hcloud_firewall.app` | Ingress 80/tcp, 443/tcp (+443/udp for HTTP/3) from anywhere, 22/tcp from `admin_cidrs`. |
| `hcloud_firewall.runner` | Ingress 22/tcp from `admin_cidrs` only; egress limited to 80/443/tcp, 53, 123/udp, ICMP. |
| `hcloud_placement_group` (spread) | The two VMs never share a physical host. |
| `hcloud_primary_ip` (optional) | Persistent IPv4/IPv6 that survive server replacement (`use_primary_ips`). |
| `hcloud_ssh_key` | ed25519 admin key (also prevents Hetzner from mailing a root password). |
| `aws_s3_bucket` + lifecycle (optional) | PostgreSQL backup bucket on Hetzner Object Storage, objects expire after 35 days. |

Both VMs are configured by cloud-init ([`../cloud-init`](../cloud-init)): non-root admin user with
sudo, SSH key-only (ed25519, no root login), Fail2Ban, unattended-upgrades, chrony (Hetzner NTP),
kernel sysctls (unprivileged BPF disabled), Docker Engine from Docker's apt repository with log
rotation, host firewall rules for the private network, and the Beszel agent bound to the private IP.

## Security model in one paragraph

Docker publishes ports through iptables and bypasses ufw, so the **Hetzner firewall is the
perimeter towards the internet**: on the app VM only Traefik (80/443) and SSH from `admin_cidrs`
are reachable from it; Coolify's own ports (8000/6001/6002) and Traefik's dashboard (8080) are not.
Hetzner firewalls do not filter **private-network** traffic, so both VMs filter it on the host. The
runner publishes the `sandbox-runner` port on `10.0.1.3` only, its `DOCKER-USER` chain accepts it
from the app VM (`10.0.1.2`) only and no container may reach the metadata service
`169.254.169.254`. The app VM drops every connection the runner opens (`INPUT` and `DOCKER-USER`,
`prreview-app-firewall.service`), because the runner executes untrusted code and its
`sandbox-runner` container holds `docker.sock`; connections the app VM opens to the runner still
get their replies. `user_data` is stored in the Terraform state and readable via the metadata
service, so it never contains secrets.

## Usage

Requirements: Terraform >= 1.6 (validated with 1.17.1), a Hetzner Cloud project with a read/write
API token, an ed25519 SSH key, the public IP ranges of your administrators and a DNS zone.

```bash
cd infra/terraform
cp terraform.tfvars.example terraform.tfvars        # git-ignored; edit domain, key, admin_cidrs
export TF_VAR_hcloud_token='<hetzner-api-token>'    # or HCLOUD_TOKEN; never commit it
terraform init
terraform fmt -check -recursive && terraform validate
terraform plan -out tfplan                          # review: 2 servers, network, firewalls, ...
terraform apply tfplan
terraform output                                    # IPs, DNS records, SSH and tunnel commands
```

Then create the DNS records from `terraform output dns_records` (A/AAAA for the domain and its
`coolify.`, `errors.` and `monitor.` names) and continue with
[docs/runbooks/deploy.md](../../docs/runbooks/deploy.md).

### State

The state contains server metadata, IPs and the rendered `user_data` (no application secrets; the
API token and Object Storage keys are provider configuration and are not written to state). Keep it
private anyway: use a local encrypted disk or a private remote backend, for example Terraform Cloud
(with state locking) or an S3 backend on a separate Object Storage bucket (no lock table: make sure
only one operator applies at a time):

```hcl
# backend.tf (example, not committed by default)
terraform {
  backend "s3" {
    bucket                      = "prreview-tfstate-<random>"
    key                         = "prod/terraform.tfstate"
    region                      = "fsn1"
    endpoints                   = { s3 = "https://fsn1.your-objectstorage.com" }
    use_path_style              = true
    skip_credentials_validation = true
    skip_region_validation      = true
    skip_requesting_account_id  = true
    skip_s3_checksum            = true
  }
}
```

### Day-2 operations

- `user_data`, `image` and `ssh_keys` changes are ignored after creation (they would recreate a
  server). The runner is stateless; re-provision it deliberately with
  `terraform apply -replace=hcloud_server.runner`, then reinstall `runner.env`. Replacing the app
  VM means a migration: restore PostgreSQL from backup ([backup-restore](../../docs/runbooks/backup-restore.md)).
- Delete protection is on by default (servers, network, primary IPs). To tear down: set
  `enable_delete_protection = false`, `terraform apply`, then `terraform destroy`. A managed backup
  bucket has `prevent_destroy`; run `terraform state rm 'aws_s3_bucket.backups[0]'
  'aws_s3_bucket_lifecycle_configuration.backups[0]'` first to keep it.
- The rendered `user_data` must stay below Hetzner's 32 KiB limit (enforced by a precondition;
  currently about 19 KiB for the app VM and 28 KiB for the runner).
- Cost-optimized `cx` types are sometimes out of stock in a location. Try another EU location
  (`fsn1`, `hel1`) or a larger type; Arm (`cax`) types need multi-arch images.

## Optional: backup bucket on Hetzner Object Storage

PostgreSQL dumps go to an S3-compatible bucket with a **35-day retention** (lifecycle expiration),
written by Coolify's scheduled backups and by the fallback cron job
(`infra/scripts/backup-postgres.sh`). Hetzner Object Storage credentials are project-wide: use a
separate Hetzner project for backups if other buckets must stay out of reach of the app VM.

**With Terraform** (AWS provider pointed at `https://<location>.your-objectstorage.com`; note that
`terraform init` downloads the AWS provider even while `create_backup_bucket = false`):

```bash
export AWS_ACCESS_KEY_ID='<object-storage-access-key>' AWS_SECRET_ACCESS_KEY='<secret-key>'
# If the S3 API rejects requests because of the newer AWS SDK checksum headers:
export AWS_REQUEST_CHECKSUM_CALCULATION=when_required AWS_RESPONSE_CHECKSUM_VALIDATION=when_required
terraform apply -var create_backup_bucket=true -var backup_bucket_name=prreview-pg-backups-<random>
```

**Manually** (Hetzner Console -> Object Storage -> Create Bucket, private, then the lifecycle rule
with the AWS CLI):

```bash
EP=https://fsn1.your-objectstorage.com; B=prreview-pg-backups-<random>
aws s3api put-bucket-lifecycle-configuration --endpoint-url "$EP" --region fsn1 --bucket "$B" \
  --lifecycle-configuration '{"Rules":[{"ID":"expire-after-35-days","Status":"Enabled","Filter":{},
    "Expiration":{"Days":35},"AbortIncompleteMultipartUpload":{"DaysAfterInitiation":1}}]}'
aws s3api get-bucket-lifecycle-configuration --endpoint-url "$EP" --region fsn1 --bucket "$B"
```

Object Lock (immutable backups) must be chosen when the bucket is created; consider it if the
threat model includes an attacker deleting backups with the app VM's credentials.

## Cost estimate

Hetzner list prices for Germany/Finland, **excluding VAT**, as published after Hetzner's
15 June 2026 price adjustment and checked in November 2026. **Prices change: verify them on
<https://www.hetzner.com/cloud> and <https://www.hetzner.com/storage/object-storage> before
budgeting.**

| Item | Quantity | EUR / month |
| --- | ---: | ---: |
| `cx33` app VM (4 vCPU, 8 GB RAM, 80 GB disk, 20 TB traffic) | 1 | 8.49 |
| `cx23` runner VM (2 vCPU, 4 GB RAM, 40 GB disk, 20 TB traffic) | 1 | 5.49 |
| Primary IPv4 address | 2 | 1.00 |
| Primary IPv6 address | 2 | 0.00 |
| Automatic backups of the app VM (20 % of its price) | 1 | 1.70 |
| Object Storage base price (includes ~1 TB storage and ~1 TB egress) | 1 | ~6.49 |
| Private network, firewalls, placement group | - | 0.00 |
| **Total, excl. VAT** | | **~23.20** |
| Total incl. 19 % German VAT (if applicable) | | ~27.60 |

Rough order of magnitude: **EUR 20-30 per month** for Hetzner. Not included: Gemini API usage
(capped by `PRREVIEW_MONTHLY_LLM_BUDGET_USD`, default 50 USD), Langfuse Cloud (free Hobby tier
limits apply), the domain name and an SMTP relay for GlitchTip mail.
