# ADR-0008: Hetzner Cloud + Coolify, provisioned with Terraform and cloud-init

- Status: accepted

## Decision
Two EU VMs on a private network: `app` (Coolify running api, worker, Postgres, GlitchTip, Beszel hub) and `runner`
(sandbox only, no public ingress). Terraform creates network, firewalls, keys and servers; cloud-init hardens the OS
(ed25519-only SSH, Fail2Ban, unattended upgrades) and installs Docker and gVisor. Coolify deploys scanned images from
GHCR when the release workflow (v* tags, gated by repository variables) calls its webhook; the images are
signed and attested once the repository is public.

## Consequences
Low fixed cost (two small VMs; verify current prices) and full control of data location; the operator owns patching,
backups and incident response (runbooks in `docs/runbooks/`).
