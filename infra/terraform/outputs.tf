output "app_public_ipv4" {
  description = "Public IPv4 of the app VM (A records for every name in dns_records)."
  value       = hcloud_server.app.ipv4_address
}

output "app_public_ipv6" {
  description = "Public IPv6 of the app VM (AAAA records for every name in dns_records)."
  value       = hcloud_server.app.ipv6_address
}

output "runner_public_ipv4" {
  description = "Public IPv4 of the runner VM (egress and admin SSH only; no DNS record needed)."
  value       = hcloud_server.runner.ipv4_address
}

output "runner_public_ipv6" {
  description = "Public IPv6 of the runner VM."
  value       = hcloud_server.runner.ipv6_address
}

output "app_private_ip" {
  description = "Private network IP of the app VM."
  value       = one([for n in hcloud_server.app.network : n.ip])
}

output "runner_private_ip" {
  description = "Private network IP of the runner VM."
  value       = one([for n in hcloud_server.runner.network : n.ip])
}

output "sandbox_url" {
  description = "Value for PRREVIEW_SANDBOX_URL in the Coolify app environment."
  value       = "http://${var.runner_private_ip}:8081"
}

output "network_id" {
  description = "ID of the private network."
  value       = hcloud_network.main.id
}

output "dns_records" {
  description = "DNS records to create at your DNS provider (all names point to the app VM)."
  value = {
    for name in values(local.public_hostnames) : name => {
      A    = hcloud_server.app.ipv4_address
      AAAA = hcloud_server.app.ipv6_address
    }
  }
}

output "ssh" {
  description = "SSH entry points (only reachable from admin_cidrs)."
  value = {
    app            = "ssh ${var.admin_username}@${hcloud_server.app.ipv4_address}"
    runner         = "ssh ${var.admin_username}@${hcloud_server.runner.ipv4_address}"
    runner_via_app = "ssh -J ${var.admin_username}@${hcloud_server.app.ipv4_address} ${var.admin_username}@${var.runner_private_ip}"
    coolify_tunnel = "ssh -N -L 8000:127.0.0.1:8000 -L 6001:127.0.0.1:6001 -L 6002:127.0.0.1:6002 ${var.admin_username}@${hcloud_server.app.ipv4_address}"
  }
}

output "backup_bucket" {
  description = "Backup bucket settings for Coolify's S3 storage and /etc/prreview/backup.env (null if not managed here)."
  value = var.create_backup_bucket ? {
    name           = aws_s3_bucket.backups[0].bucket
    endpoint       = local.object_storage_endpoint
    region         = var.object_storage_location
    retention_days = var.backup_retention_days
  } : null
}
