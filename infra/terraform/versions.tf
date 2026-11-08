terraform {
  required_version = ">= 1.6"

  required_providers {
    hcloud = {
      source  = "hetznercloud/hcloud"
      version = "~> 1.70"
    }
    # Only used when create_backup_bucket = true, pointed at the Hetzner Object Storage S3 endpoint.
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}
