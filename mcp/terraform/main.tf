# SPDX-FileCopyrightText: 2026 StigReady
# SPDX-License-Identifier: LicenseRef-StigReady-Proprietary
# One function, its public URL, a logs-only execution role and a short-retention log group. No VPC, no secrets, no
# environment variables: the function reads only https://stigready.com/catalog.json and
# https://stigready.com/applied/evidence/evidence.json over the public internet.

locals {
  log_group_name = "/aws/lambda/${var.function_name}"
}

data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.seller_account_id]
    }
  }
}

resource "aws_iam_role" "fn" {
  name                 = var.function_name
  description          = "StigReady catalog MCP server (Lambda): writes its own logs, nothing else."
  assume_role_policy   = data.aws_iam_policy_document.assume.json
  max_session_duration = 3600
}

# Least privilege: write to this function's own log group. The group is created below, so no logs:CreateLogGroup.
data "aws_iam_policy_document" "logs" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.fn.arn}:*"]
  }
}

resource "aws_iam_role_policy" "logs" {
  name   = "logs"
  role   = aws_iam_role.fn.id
  policy = data.aws_iam_policy_document.logs.json
}

resource "aws_cloudwatch_log_group" "fn" {
  name              = local.log_group_name
  retention_in_days = var.log_retention_days
}

resource "aws_lambda_function" "fn" {
  function_name                  = var.function_name
  description                    = "Public read-only MCP server for the StigReady catalog (stigready.com/catalog.json)."
  role                           = aws_iam_role.fn.arn
  runtime                        = var.runtime
  architectures                  = [var.architecture]
  handler                        = "src/handler.handler"
  filename                       = var.package_path
  source_code_hash               = filebase64sha256(var.package_path)
  memory_size                    = var.memory_mb
  timeout                        = var.timeout_seconds
  reserved_concurrent_executions = var.reserved_concurrency

  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.fn.name
  }

  depends_on = [aws_iam_role_policy.logs]
}

# The public endpoint: no inbound auth (public catalog data). CORS here answers browser preflights; the function
# sends the same headers itself for local runs.
resource "aws_lambda_function_url" "fn" {
  function_name      = aws_lambda_function.fn.function_name
  authorization_type = "NONE"
  invoke_mode        = "BUFFERED"

  cors {
    allow_origins  = ["*"]
    allow_methods  = ["GET", "POST"]
    allow_headers  = ["content-type", "accept", "mcp-protocol-version", "mcp-session-id", "last-event-id"]
    expose_headers = ["mcp-protocol-version", "mcp-session-id"]
    max_age        = 86400
  }
}

# A public (NONE) function URL needs both permissions for anonymous callers: InvokeFunctionUrl, and InvokeFunction
# limited to calls that arrive through the function URL.
resource "aws_lambda_permission" "url" {
  statement_id           = "PublicFunctionUrl"
  action                 = "lambda:InvokeFunctionUrl"
  function_name          = aws_lambda_function.fn.function_name
  principal              = "*"
  function_url_auth_type = "NONE"
}

resource "aws_lambda_permission" "url_invoke" {
  statement_id             = "PublicFunctionUrlInvoke"
  action                   = "lambda:InvokeFunction"
  function_name            = aws_lambda_function.fn.function_name
  principal                = "*"
  invoked_via_function_url = true
}
