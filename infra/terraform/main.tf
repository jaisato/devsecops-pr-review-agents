provider "hcloud" {
  # null falls back to the HCLOUD_TOKEN environment variable.
  token = var.hcloud_token
}

# Hetzner Object Storage speaks the S3 API. The provider is configured even when no bucket is
# managed, so it gets placeholder credentials and never calls AWS endpoints.
provider "aws" {
  region     = var.object_storage_location
  access_key = var.create_backup_bucket ? var.object_storage_access_key : "unused"
  secret_key = var.create_backup_bucket ? var.object_storage_secret_key : "unused"

  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
  skip_requesting_account_id  = true
  s3_use_path_style           = true

  endpoints {
    s3 = local.object_storage_endpoint
  }
}

locals {
  labels = {
    project    = var.name_prefix
    managed-by = "terraform"
  }

  any_ip = ["0.0.0.0/0", "::/0"]

  # Fixed container addressing, shared with infra/runner/squid.conf and runner.env.example: change
  # them together. Neither pool may overlap the Hetzner private network.
  app_docker_address_pool    = "172.16.0.0/12"
  runner_docker_address_pool = "172.20.0.0/14"
  sandbox_egress_subnet      = "172.30.0.0/24"

  hostnames = {
    app    = "${var.name_prefix}-app"
    runner = "${var.name_prefix}-runner"
  }

  # Public names served by Traefik on the app VM (A/AAAA records -> app VM).
  public_hostnames = {
    app       = var.domain
    coolify   = "coolify.${var.domain}"
    glitchtip = "errors.${var.domain}"
    beszel    = "monitor.${var.domain}"
  }

  object_storage_endpoint = "https://${var.object_storage_location}.your-objectstorage.com"

  primary_ips = var.use_primary_ips ? {
    "app-ipv4"    = { role = "app", type = "ipv4" }
    "app-ipv6"    = { role = "app", type = "ipv6" }
    "runner-ipv4" = { role = "runner", type = "ipv4" }
    "runner-ipv6" = { role = "runner", type = "ipv6" }
  } : {}

  runner_egress_rules = [
    { description = "HTTPS: registries via the Squid allow-list, container images, apt repos", protocol = "tcp", port = "443" },
    { description = "HTTP: Ubuntu apt mirrors, metadata service", protocol = "tcp", port = "80" },
    { description = "DNS", protocol = "udp", port = "53" },
    { description = "DNS over TCP", protocol = "tcp", port = "53" },
    { description = "NTP", protocol = "udp", port = "123" },
    { description = "ICMP (path MTU discovery, diagnostics)", protocol = "icmp", port = null },
  ]

  app_user_data = templatefile("${path.module}/../cloud-init/app.yaml.tftpl", {
    hostname             = local.hostnames.app
    admin_username       = var.admin_username
    ssh_public_key       = trimspace(var.ssh_public_key)
    private_network_cidr = var.network_cidr
    app_private_ip       = var.app_private_ip
    runner_private_ip    = var.runner_private_ip
    docker_address_pool  = local.app_docker_address_pool
    install_coolify      = var.install_coolify
    beszel_agent_image   = var.beszel_agent_image
    beszel_agent_key     = var.beszel_agent_key
    backup_script_gz_b64 = base64gzip(file("${path.module}/../scripts/backup-postgres.sh"))
  })

  runner_user_data = templatefile("${path.module}/../cloud-init/runner.yaml.tftpl", {
    hostname                  = local.hostnames.runner
    admin_username            = var.admin_username
    ssh_public_key            = trimspace(var.ssh_public_key)
    private_network_cidr      = var.network_cidr
    app_private_ip            = var.app_private_ip
    runner_private_ip         = var.runner_private_ip
    docker_address_pool       = local.runner_docker_address_pool
    sandbox_egress_subnet     = local.sandbox_egress_subnet
    sandbox_egress_ip_range   = cidrsubnet(local.sandbox_egress_subnet, 1, 1)
    beszel_agent_image        = var.beszel_agent_image
    beszel_agent_key          = var.beszel_agent_key
    runner_compose_gz_b64     = base64gzip(file("${path.module}/../runner/docker-compose.yml"))
    squid_conf_gz_b64         = base64gzip(file("${path.module}/../runner/squid.conf"))
    runner_env_example_gz_b64 = base64gzip(file("${path.module}/../runner/runner.env.example"))
    verify_script_gz_b64      = base64gzip(file("${path.module}/../scripts/verify-runner-isolation.sh"))
  })
}

# --- Private network ---------------------------------------------------------------------------------

resource "hcloud_network" "main" {
  name              = "${var.name_prefix}-net"
  ip_range          = var.network_cidr
  delete_protection = var.enable_delete_protection
  labels            = local.labels
}

resource "hcloud_network_subnet" "main" {
  network_id   = hcloud_network.main.id
  type         = "cloud"
  network_zone = var.network_zone
  ip_range     = var.subnet_cidr

  lifecycle {
    precondition {
      condition     = cidrsubnet("${cidrhost(var.subnet_cidr, 0)}/${split("/", var.network_cidr)[1]}", 0, 0) == cidrsubnet(var.network_cidr, 0, 0) && tonumber(split("/", var.subnet_cidr)[1]) >= tonumber(split("/", var.network_cidr)[1])
      error_message = "subnet_cidr must lie inside network_cidr."
    }
    precondition {
      condition = alltrue([
        for ip in [var.app_private_ip, var.runner_private_ip] :
        cidrsubnet("${ip}/${split("/", var.subnet_cidr)[1]}", 0, 0) == cidrsubnet(var.subnet_cidr, 0, 0)
      ]) && var.app_private_ip != var.runner_private_ip
      error_message = "app_private_ip and runner_private_ip must be distinct addresses inside subnet_cidr."
    }
  }
}

# --- Access --------------------------------------------------------------------------------------------

resource "hcloud_ssh_key" "admin" {
  name       = "${var.name_prefix}-admin"
  public_key = trimspace(var.ssh_public_key)
  labels     = local.labels
}

# Public ingress for the app VM: only 80/443 (Traefik) and SSH from the admin networks. Docker
# bypasses ufw, so this Hetzner firewall is the perimeter towards the internet: Coolify's
# 8000/6001/6002 and Traefik's 8080 are not reachable from it. It does not filter the private
# network; the app VM drops connections opened by the runner on the host (prreview-app-firewall).
resource "hcloud_firewall" "app" {
  name   = "${var.name_prefix}-app"
  labels = merge(local.labels, { role = "app" })

  rule {
    description = "SSH from admin networks"
    direction   = "in"
    protocol    = "tcp"
    port        = "22"
    source_ips  = var.admin_cidrs
  }

  rule {
    description = "HTTP (ACME HTTP-01, redirect to HTTPS)"
    direction   = "in"
    protocol    = "tcp"
    port        = "80"
    source_ips  = local.any_ip
  }

  rule {
    description = "HTTPS (Traefik)"
    direction   = "in"
    protocol    = "tcp"
    port        = "443"
    source_ips  = local.any_ip
  }

  dynamic "rule" {
    for_each = var.enable_http3 ? ["udp-443"] : []
    content {
      description = "HTTP/3 (QUIC, Traefik)"
      direction   = "in"
      protocol    = "udp"
      port        = "443"
      source_ips  = local.any_ip
    }
  }
}

# The runner has no public ingress except SSH from the admin networks. TCP 8081 is reachable from
# the app VM over the private network only (Hetzner firewalls do not filter private traffic; the
# runner restricts it again on the host).
resource "hcloud_firewall" "runner" {
  name   = "${var.name_prefix}-runner"
  labels = merge(local.labels, { role = "runner" })

  rule {
    description = "SSH from admin networks"
    direction   = "in"
    protocol    = "tcp"
    port        = "22"
    source_ips  = var.admin_cidrs
  }

  dynamic "rule" {
    for_each = var.runner_restrict_egress ? local.runner_egress_rules : []
    content {
      description     = rule.value.description
      direction       = "out"
      protocol        = rule.value.protocol
      port            = rule.value.port
      destination_ips = local.any_ip
    }
  }
}

resource "hcloud_placement_group" "spread" {
  name   = "${var.name_prefix}-spread"
  type   = "spread"
  labels = local.labels
}

resource "hcloud_primary_ip" "this" {
  for_each = local.primary_ips

  name              = "${var.name_prefix}-${each.key}"
  type              = each.value.type
  location          = var.location
  auto_delete       = false
  delete_protection = var.enable_delete_protection
  labels            = merge(local.labels, { role = each.value.role })
}

# --- Servers -------------------------------------------------------------------------------------------

resource "hcloud_server" "app" {
  name                     = local.hostnames.app
  server_type              = var.app_server_type
  image                    = var.image
  location                 = var.location
  ssh_keys                 = [hcloud_ssh_key.admin.id]
  firewall_ids             = [hcloud_firewall.app.id]
  placement_group_id       = hcloud_placement_group.spread.id
  backups                  = var.enable_backups
  delete_protection        = var.enable_delete_protection
  rebuild_protection       = var.enable_delete_protection
  shutdown_before_deletion = true
  user_data                = local.app_user_data
  labels                   = merge(local.labels, { role = "app" })

  public_net {
    ipv4_enabled = true
    ipv4         = try(hcloud_primary_ip.this["app-ipv4"].id, null)
    ipv6_enabled = true
    ipv6         = try(hcloud_primary_ip.this["app-ipv6"].id, null)
  }

  network {
    network_id = hcloud_network.main.id
    ip         = var.app_private_ip
  }

  depends_on = [hcloud_network_subnet.main]

  lifecycle {
    # These attributes force a new server. Re-provision deliberately with
    # `terraform apply -replace=hcloud_server.app` (see README.md) instead of on every edit.
    ignore_changes = [user_data, image, ssh_keys]

    precondition {
      condition     = length(local.app_user_data) <= 32768
      error_message = "The rendered app cloud-init exceeds Hetzner's 32 KiB user_data limit."
    }
  }
}

resource "hcloud_server" "runner" {
  name                     = local.hostnames.runner
  server_type              = var.runner_server_type
  image                    = var.image
  location                 = var.location
  ssh_keys                 = [hcloud_ssh_key.admin.id]
  firewall_ids             = [hcloud_firewall.runner.id]
  placement_group_id       = hcloud_placement_group.spread.id
  backups                  = false
  delete_protection        = var.enable_delete_protection
  rebuild_protection       = var.enable_delete_protection
  shutdown_before_deletion = true
  user_data                = local.runner_user_data
  labels                   = merge(local.labels, { role = "runner" })

  public_net {
    # Public addresses are needed for egress (images, apt, allow-listed registries). Ingress is
    # limited to SSH from admin_cidrs by hcloud_firewall.runner.
    ipv4_enabled = true
    ipv4         = try(hcloud_primary_ip.this["runner-ipv4"].id, null)
    ipv6_enabled = true
    ipv6         = try(hcloud_primary_ip.this["runner-ipv6"].id, null)
  }

  network {
    network_id = hcloud_network.main.id
    ip         = var.runner_private_ip
  }

  depends_on = [hcloud_network_subnet.main]

  lifecycle {
    ignore_changes = [user_data, image, ssh_keys]

    precondition {
      condition     = length(local.runner_user_data) <= 32768
      error_message = "The rendered runner cloud-init exceeds Hetzner's 32 KiB user_data limit."
    }
  }
}

# --- Optional: PostgreSQL backup bucket on Hetzner Object Storage -------------------------------------

resource "aws_s3_bucket" "backups" {
  count = var.create_backup_bucket ? 1 : 0

  bucket        = var.backup_bucket_name
  force_destroy = false

  lifecycle {
    # Backups outlive the stack: remove the bucket from state before `terraform destroy`.
    prevent_destroy = true

    precondition {
      condition     = var.backup_bucket_name != null
      error_message = "Set backup_bucket_name when create_backup_bucket = true."
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "backups" {
  count = var.create_backup_bucket ? 1 : 0

  bucket = aws_s3_bucket.backups[0].id

  rule {
    id     = "expire-after-${var.backup_retention_days}-days"
    status = "Enabled"

    filter {}

    expiration {
      days = var.backup_retention_days
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
}
