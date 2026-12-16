# SPDX-FileCopyrightText: 2026 StigReady
# SPDX-License-Identifier: LicenseRef-StigReady-Proprietary
# The StigReady catalog MCP server on an AWS Lambda function URL (phase 1: the plain *.lambda-url.* address).
# Phase 2, not here: CloudFront, the mcp.stigready.com name, ACM and Route 53.
#
# State follows the other StigReady roots: the S3 bucket stigready-tfstate-<seller account id> in us-east-1 with S3
# native locking, one key per root. This repository is public, so the bucket name (it carries the account ID) is not
# written here; it is passed at init (README.md, "Apply").

terraform {
  required_version = ">= 1.10"

  required_providers {
    # The same pin as the other StigReady AWS roots, so the CI provider mirror already holds it.
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.70.0, < 7.0.0"
    }
  }

  # Partial configuration: terraform init -backend-config=... (README.md).
  backend "s3" {}
}

provider "aws" {
  region              = var.region
  profile             = var.aws_profile
  allowed_account_ids = [var.seller_account_id] # a profile that resolves to any other account fails before any call

  default_tags {
    tags = {
      Project   = "stigready-catalog-mcp"
      ManagedBy = "terraform"
      Repo      = "stigready/stigready-web"
    }
  }
}
