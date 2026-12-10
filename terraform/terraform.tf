terraform {
  required_providers {
    vultr = {
      source  = "vultr/vultr"
      version = "~> 2.29.1"
    }
  }

  required_version = ">= 1.2"

  # Recommended for production: uncomment this block, copy backend.hcl.example
  # to backend.hcl (gitignored), and initialize with:
  #   terraform init -backend-config=backend.hcl
  # Requires Terraform >= 1.10 when using native S3 lockfiles (use_lockfile = true).
  #
  # backend "s3" {}
}

provider "vultr" {
  api_key     = var.VULTR_API_KEY
  rate_limit  = 100
  retry_limit = 3
}
