# SPDX-FileCopyrightText: 2026 StigReady
# SPDX-License-Identifier: LicenseRef-StigReady-Proprietary
variable "seller_account_id" {
  description = "The commercial seller AWS account ID (12 digits). Required; not stored in this public repository."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.seller_account_id))
    error_message = "seller_account_id must be a 12-digit AWS account ID."
  }
}

variable "aws_profile" {
  description = "AWS CLI profile for the seller account (the owner's SSO profile)."
  type        = string
  default     = "stigready"
}

variable "region" {
  description = "Region for the function. us-east-1, where the other StigReady resources and the state bucket are."
  type        = string
  default     = "us-east-1"
}

variable "function_name" {
  description = "Lambda function name (also names the role and the log group)."
  type        = string
  default     = "stigready-catalog-mcp"
}

variable "package_path" {
  description = "The deployment zip built by ../scripts/package.sh."
  type        = string
  default     = "../build/function.zip"
}

variable "runtime" {
  description = "Lambda Node.js runtime."
  type        = string
  default     = "nodejs22.x"
}

variable "architecture" {
  description = "arm64 (Graviton, cheaper per GB-second) or x86_64. The package is pure JavaScript, so either works."
  type        = string
  default     = "arm64"

  validation {
    condition     = contains(["arm64", "x86_64"], var.architecture)
    error_message = "architecture must be arm64 or x86_64."
  }
}

variable "memory_mb" {
  description = "Function memory. The catalog is about 34 KB and evidence.json is small; 256 MB is plenty."
  type        = number
  default     = 256
}

variable "timeout_seconds" {
  description = "Function timeout. Each upstream fetch times out at 5 s; one call makes at most two."
  type        = number
  default     = 15
}

variable "reserved_concurrency" {
  description = "Hard cap on concurrent executions: the abuse and cost ceiling for a public, unauthenticated URL."
  type        = number
  default     = 5

  validation {
    condition     = var.reserved_concurrency >= 1 && var.reserved_concurrency <= 20
    error_message = "reserved_concurrency must be between 1 and 20."
  }
}

variable "log_retention_days" {
  description = "CloudWatch log retention. Logs hold coarse metrics only (method, tool, ok, duration)."
  type        = number
  default     = 14
}
