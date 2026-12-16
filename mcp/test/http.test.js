// SPDX-FileCopyrightText: 2026 StigReady
// SPDX-License-Identifier: LicenseRef-StigReady-Proprietary
// The HTTP layer: stateless streamable HTTP over the SDK, CORS, method and size limits, and the Lambda adapter.
import test from "node:test";
import assert from "node:assert/strict";
import { handleRequest, MAX_BODY_BYTES } from "../src/http.js";
import { caches } from "./helpers.js";

const HEADERS = { "content-type": "application/json", accept: "application/json, text/event-stream" };
const rpc = (method, params = {}, id = 1) => ({ jsonrpc: "2.0", id, method, params });
async function post(c, body, extra = {}) {
  const res = await handleRequest(new Request("http://127.0.0.1/mcp", { method: "POST", headers: { ...HEADERS, ...extra }, body: JSON.stringify(body) }), c);
  const text = await res.text();
  return { res, text, json: text ? JSON.parse(text) : null };
}
const INIT = rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "0" } });

test("initialize answers with server info and tools capability, with CORS", async () => {
  const { res, json } = await post(caches(), INIT);
  assert.equal(res.status, 200);
  assert.equal(json.result.serverInfo.name, "stigready-catalog");
  assert.ok(json.result.capabilities.tools);
  assert.equal(res.headers.get("access-control-allow-origin"), "*");
  assert.equal(res.headers.get("mcp-session-id"), null, "stateless: no session");
});

test("tools/list: exactly the four tools, each with a title and readOnlyHint", async () => {
  const { json } = await post(caches(), rpc("tools/list"), { "mcp-protocol-version": "2025-06-18" });
  const tools = json.result.tools;
  assert.deepEqual(tools.map((t) => t.name).sort(), ["get_product", "get_scan_summary", "list_versions", "search_products"]);
  for (const t of tools) {
    assert.ok(t.title, t.name);
    assert.equal(t.annotations.readOnlyHint, true, t.name);
    assert.equal(t.annotations.destructiveHint, false, t.name);
    assert.ok(t.inputSchema && t.inputSchema.type === "object", t.name);
  }
});

test("tools/call returns the JSON envelope; bad arguments are rejected by the schema", async () => {
  const c = caches();
  const { json } = await post(c, rpc("tools/call", { name: "get_product", arguments: { id: "stigapplied-rocky-9-x86_64-stig" } }));
  const body = JSON.parse(json.result.content[0].text);
  assert.equal(body.product.id, "stigapplied-rocky-9-x86_64-stig");
  const bad = await post(c, rpc("tools/call", { name: "search_products", arguments: { arch: "sparc" } }));
  assert.ok(bad.json.error || bad.json.result.isError);
  const none = await post(c, rpc("tools/call", { name: "compare_tiers", arguments: {} }));
  assert.ok(none.json.error || none.json.result.isError);
});

test("OPTIONS preflight, GET /mcp 405, unknown path 404, oversized body 413", async () => {
  const c = caches();
  const pre = await handleRequest(new Request("http://127.0.0.1/mcp", { method: "OPTIONS" }), c);
  assert.equal(pre.status, 204);
  assert.match(pre.headers.get("access-control-allow-methods"), /POST/);
  assert.match(pre.headers.get("access-control-allow-headers"), /mcp-protocol-version/);
  assert.equal((await handleRequest(new Request("http://127.0.0.1/mcp"), c)).status, 405);
  assert.equal((await handleRequest(new Request("http://127.0.0.1/nope"), c)).status, 404);
  assert.equal((await handleRequest(new Request("http://127.0.0.1/health"), c)).status, 200);
  const big = await handleRequest(new Request("http://127.0.0.1/mcp", { method: "POST", headers: HEADERS, body: "x".repeat(MAX_BODY_BYTES + 1) }), c);
  assert.equal(big.status, 413);
  const junk = await handleRequest(new Request("http://127.0.0.1/mcp", { method: "POST", headers: HEADERS, body: "{" }), c);
  assert.equal(junk.status, 400);
});

test("the Lambda handler maps a function URL event (payload 2.0) to the MCP answer", async () => {
  const { handler } = await import("../src/handler.js");
  const event = {
    version: "2.0", rawPath: "/mcp", rawQueryString: "", headers: { host: "example.lambda-url.us-east-1.on.aws", ...HEADERS },
    requestContext: { http: { method: "POST", path: "/mcp" } },
    body: Buffer.from(JSON.stringify(rpc("tools/list"))).toString("base64"), isBase64Encoded: true,
  };
  const out = await handler(event);
  assert.equal(out.statusCode, 200);
  assert.equal(out.headers["access-control-allow-origin"], "*");
  assert.equal(JSON.parse(out.body).result.tools.length, 4);
  const pre = await handler({ ...event, requestContext: { http: { method: "OPTIONS" } }, body: undefined });
  assert.equal(pre.statusCode, 204);
});
