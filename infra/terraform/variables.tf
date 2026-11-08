# --- Credentials -----------------------------------------------------------------------------------

variable "hcloud_token" {
  description = "Hetzner Cloud API token (read/write) for the project. Prefer TF_VAR_hcloud_token or HCLOUD_TOKEN over a tfvars file; leave null to use HCLOUD_TOKEN."
  type        = string
  default     = null
  sensitive   = true

  validation {
    condition     = var.hcloud_token == null ? true : length(var.hcloud_token) == 64
    error_message = "A Hetzner Cloud API token is 64 characters long."
  }
}

# --- Naming, location and access ---------------------------------------------------------------------

variable "name_prefix" {
  description = "Prefix for all resource names and hostnames (e.g. prreview-app, prreview-runner)."
  type        = string
  default     = "prreview"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,20}[a-z0-9]$", var.name_prefix))
    error_message = "name_prefix must be 3-22 characters: lowercase letters, digits and hyphens."
  }
}

variable "location" {
  description = "Hetzner Cloud location in the eu-central network zone: nbg1 (Nuremberg), fsn1 (Falkenstein) or hel1 (Helsinki)."
  type        = string
  default     = "nbg1"

  validation {
    condition     = contains(["nbg1", "fsn1", "hel1"], var.location)
    error_message = "location must be one of nbg1, fsn1, hel1 (EU, network zone eu-central)."
  }
}

variable "network_zone" {
  description = "Network zone of the private subnet. All supported locations are in eu-central."
  type        = string
  default     = "eu-central"

  validation {
    condition     = var.network_zone == "eu-central"
    error_message = "Only the eu-central network zone (nbg1, fsn1, hel1) is supported."
  }
}

variable "domain" {
  description = "Public FQDN of the API/dashboard (GitHub webhook target). coolify., errors. and monitor. subdomains of it are used for Coolify, GlitchTip and Beszel."
  type        = string

  validation {
    condition     = can(regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}$", var.domain))
    error_message = "domain must be a lowercase fully qualified domain name, e.g. prreview.example.com."
  }
}

variable "ssh_public_key" {
  description = "OpenSSH ed25519 public key of the administrator (\"ssh-ed25519 AAAA... comment\")."
  type        = string

  validation {
    condition     = can(regex("^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5[A-Za-z0-9+/]+={0,3}( [^\"\\\\]*)?$", trimspace(var.ssh_public_key)))
    error_message = "Only ed25519 keys are accepted (ssh-ed25519 ...); the comment must not contain quotes or backslashes."
  }
}

variable "admin_username" {
  description = "Non-root administrator account created on both VMs (sudo, SSH key only)."
  type        = string
  default     = "ops"

  validation {
    condition     = can(regex("^[a-z_][a-z0-9_-]{0,31}$", var.admin_username)) && !contains(["root", "ubuntu", "admin"], var.admin_username)
    error_message = "admin_username must be a valid lowercase Linux user name other than root, ubuntu or admin."
  }
}

variable "admin_cidrs" {
  description = "CIDRs allowed to reach SSH (22/tcp) on both VMs, e.g. [\"203.0.113.10/32\", \"2001:db8:1234::/48\"]."
  type        = list(string)

  validation {
    condition     = length(var.admin_cidrs) > 0 && alltrue([for c in var.admin_cidrs : try(cidrsubnet(c, 0, 0) == c, false)])
    error_message = "admin_cidrs needs at least one CIDR in canonical network form (host bits zero, e.g. 203.0.113.10/32)."
  }

  validation {
    condition     = !anytrue([for c in var.admin_cidrs : contains(["0.0.0.0/0", "::/0"], c)])
    error_message = "SSH must not be open to the whole internet; list your administrator networks instead."
  }
}

# --- Servers -----------------------------------------------------------------------------------------

variable "image" {
  description = "Hetzner OS image for both VMs. The cloud-init templates target Ubuntu 24.04 LTS."
  type        = string
  default     = "ubuntu-24.04"

  validation {
    condition     = can(regex("^ubuntu-", var.image))
    error_message = "The cloud-init templates require an Ubuntu image (ubuntu-24.04 or newer LTS)."
  }
}

variable "app_server_type" {
  description = "Server type of the app VM (Coolify, api, worker, PostgreSQL, GlitchTip, Beszel hub). cx33 = 4 vCPU / 8 GB."
  type        = string
  default     = "cx33"
}

variable "runner_server_type" {
  description = "Server type of the sandbox runner VM. cx23 = 2 vCPU / 4 GB."
  type        = string
  default     = "cx23"
}

variable "enable_backups" {
  description = "Enable Hetzner automatic daily backups of the app VM (+20% of its price). The runner is stateless and never backed up."
  type        = bool
  default     = true
}

variable "enable_delete_protection" {
  description = "Enable delete/rebuild protection on servers, network and primary IPs."
  type        = bool
  default     = true
}

variable "use_primary_ips" {
  description = "Create persistent primary IPv4/IPv6 addresses (auto_delete = false) so public IPs and DNS survive server replacement."
  type        = bool
  default     = true
}

variable "enable_http3" {
  description = "Also allow UDP 443 (HTTP/3) to the app VM for Traefik."
  type        = bool
  default     = true
}

variable "runner_restrict_egress" {
  description = "Restrict the runner's public egress to HTTP(S), DNS, NTP and ICMP. Package registries are reached through the Squid allow-list on top of this."
  type        = bool
  default     = true
}

# --- Private network ---------------------------------------------------------------------------------

variable "network_cidr" {
  description = "IP range of the private network."
  type        = string
  default     = "10.0.0.0/16"

  validation {
    condition     = try(cidrsubnet(var.network_cidr, 0, 0) == var.network_cidr, false)
    error_message = "network_cidr must be an IPv4 CIDR in canonical form, e.g. 10.0.0.0/16."
  }
}

variable "subnet_cidr" {
  description = "Cloud subnet for both servers (inside network_cidr)."
  type        = string
  default     = "10.0.1.0/24"

  validation {
    condition     = try(cidrsubnet(var.subnet_cidr, 0, 0) == var.subnet_cidr, false)
    error_message = "subnet_cidr must be an IPv4 CIDR in canonical form, e.g. 10.0.1.0/24."
  }
}

variable "app_private_ip" {
  description = "Private IP of the app VM. The runner accepts sandbox requests only from this address."
  type        = string
  default     = "10.0.1.2"

  validation {
    condition     = can(regex("^(\\d{1,3}\\.){3}\\d{1,3}$", var.app_private_ip)) && can(cidrhost("${var.app_private_ip}/32", 0))
    error_message = "app_private_ip must be an IPv4 address."
  }
}

variable "runner_private_ip" {
  description = "Private IP of the runner VM (PRREVIEW_SANDBOX_URL=http://<this>:8081)."
  type        = string
  default     = "10.0.1.3"

  validation {
    condition     = can(regex("^(\\d{1,3}\\.){3}\\d{1,3}$", var.runner_private_ip)) && can(cidrhost("${var.runner_private_ip}/32", 0))
    error_message = "runner_private_ip must be an IPv4 address."
  }
}

# --- Provisioning options ----------------------------------------------------------------------------

variable "install_coolify" {
  description = "Run Coolify's official install script at first boot of the app VM. If false, follow infra/coolify/README.md to install it manually."
  type        = bool
  default     = true
}

variable "beszel_agent_image" {
  description = "Beszel agent image (pinned)."
  type        = string
  default     = "henrygd/beszel-agent:0.21.1"
}

variable "beszel_agent_key" {
  description = "Public key of the Beszel hub (\"ssh-ed25519 AAAA...\"). Empty: the agents are installed but not started (see infra/coolify/README.md)."
  type        = string
  default     = ""

  validation {
    condition     = var.beszel_agent_key == "" || can(regex("^ssh-ed25519 [A-Za-z0-9+/]+={0,3}$", var.beszel_agent_key))
    error_message = "beszel_agent_key must be empty or an ssh-ed25519 public key without comment."
  }
}

# --- Optional backup bucket (Hetzner Object Storage via the AWS provider) ----------------------------

variable "create_backup_bucket" {
  description = "Create the PostgreSQL backup bucket with a lifecycle rule. Needs Object Storage S3 credentials (object_storage_* variables or AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY)."
  type        = bool
  default     = false
}

variable "backup_bucket_name" {
  description = "Name of the backup bucket (required when create_backup_bucket = true). Bucket names are shared by all Object Storage customers: add a random suffix."
  type        = string
  default     = null

  validation {
    condition     = var.backup_bucket_name == null ? true : can(regex("^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$", var.backup_bucket_name))
    error_message = "backup_bucket_name must be 3-63 characters: lowercase letters, digits and hyphens."
  }
}

variable "object_storage_location" {
  description = "Object Storage location; the S3 endpoint is https://<location>.your-objectstorage.com."
  type        = string
  default     = "fsn1"

  validation {
    condition     = contains(["fsn1", "nbg1", "hel1"], var.object_storage_location)
    error_message = "object_storage_location must be fsn1, nbg1 or hel1."
  }
}

variable "object_storage_access_key" {
  description = "Object Storage S3 access key (only for create_backup_bucket). Null: use AWS_ACCESS_KEY_ID from the environment."
  type        = string
  default     = null
  sensitive   = true
}

variable "object_storage_secret_key" {
  description = "Object Storage S3 secret key (only for create_backup_bucket). Null: use AWS_SECRET_ACCESS_KEY from the environment."
  type        = string
  default     = null
  sensitive   = true
}

variable "backup_retention_days" {
  description = "Days after which backup objects expire (bucket lifecycle rule)."
  type        = number
  default     = 35

  validation {
    condition     = var.backup_retention_days >= 7 && var.backup_retention_days == floor(var.backup_retention_days)
    error_message = "backup_retention_days must be a whole number >= 7."
  }
}
