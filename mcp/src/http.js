// SPDX-FileCopyrightText: 2026 StigReady
// SPDX-License-Identifier: LicenseRef-StigReady-Proprietary
// One Web-standard request handler (Request -> Response) shared by the Lambda function URL (handler.js) and the local
// server (local.js). Stateless streamable HTTP: POST /mcp carries JSON-RPC and gets a JSON answer; no sessions, no SSE.
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { buildServer, SERVER_INFO } from "./server.js";
import { CATALOG_URL } from "./config.js";

export const MAX_BODY_BYTES = 64 * 1024;

export const CORS_HEADERS = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST, OPTIONS",
  "access-control-allow-headers": "content-type, accept, mcp-protocol-version, mcp-session-id, last-event-id",
  "access-control-expose-headers": "mcp-protocol-version, mcp-session-id",
  "access-control-max-age": "86400",
};

function withCors(res) {
  const h = new Headers(res.headers);
  for (const [k, v] of Object.entries(CORS_HEADERS)) h.set(k, v);
  h.set("x-content-type-options", "nosniff");
  h.set("cache-control", "no-store");
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
}
function json(status, obj, extra = {}) {
  return new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json", ...extra } });
}

/** @param {Request} request @param {{catalog: any, evidence: any}} caches @param {(o: object) => void} [log] */
export async function handleRequest(request, caches, log = () => {}) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const method = request.method.toUpperCase();
  if (method === "OPTIONS") return withCors(new Response(null, { status: 204 }));
  if (path === "/health" && method === "GET") return withCors(json(200, { ok: true }));
  if (path === "/" && method === "GET") {
    return withCors(json(200, {
      name: SERVER_INFO.name, title: SERVER_INFO.title, version: SERVER_INFO.version,
      mcp_endpoint: "/mcp", transport: "streamable-http (stateless, JSON responses)", data: CATALOG_URL,
    }));
  }
  if (path !== "/mcp") return withCors(json(404, { error: "not found; the MCP endpoint is /mcp" }));
  if (method !== "POST") {
    return withCors(json(405, { jsonrpc: "2.0", error: { code: -32000, message: "Method not allowed: POST JSON-RPC to /mcp" }, id: null },
      { allow: "POST, OPTIONS" }));
  }
  const declared = Number(request.headers.get("content-length") || 0);
  if (declared > MAX_BODY_BYTES) return withCors(json(413, { error: "request too large" }));
  const raw = await request.text();
  if (raw.length > MAX_BODY_BYTES) return withCors(json(413, { error: "request too large" }));
  let body;
  try {
    body = JSON.parse(raw);
  } catch {
    return withCors(json(400, { jsonrpc: "2.0", error: { code: -32700, message: "Parse error" }, id: null }));
  }
  const batch = Array.isArray(body) ? body : [body];
  log({ m: "rpc", methods: batch.map((b) => (b && typeof b.method === "string" ? b.method.slice(0, 40) : "?")).join(",") });
  const server = buildServer(caches, log);
  const transport = new WebStandardStreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
  try {
    await server.connect(transport);
    const res = await transport.handleRequest(request, { parsedBody: body });
    // The JSON answer is complete once handleRequest returns; read it before closing.
    const text = res.body ? await res.text() : null;
    return withCors(new Response(text, { status: res.status, headers: res.headers }));
  } catch {
    log({ m: "error", where: "transport" });
    return withCors(json(500, { jsonrpc: "2.0", error: { code: -32603, message: "Internal error" }, id: null }));
  } finally {
    await transport.close().catch(() => {});
    await server.close().catch(() => {});
  }
}
