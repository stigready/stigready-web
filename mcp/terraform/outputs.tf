# SPDX-FileCopyrightText: 2026 StigReady
# SPDX-License-Identifier: LicenseRef-StigReady-Proprietary
output "function_url" {
  description = "The MCP endpoint is this URL plus mcp (POST JSON-RPC)."
  value       = aws_lambda_function_url.fn.function_url
}

output "mcp_endpoint" {
  description = "Give this to an MCP client (streamable HTTP)."
  value       = "${trimsuffix(aws_lambda_function_url.fn.function_url, "/")}/mcp"
}

output "function_name" {
  value = aws_lambda_function.fn.function_name
}

output "log_group" {
  value = aws_cloudwatch_log_group.fn.name
}
