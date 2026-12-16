// SPDX-FileCopyrightText: 2026 StigReady
// SPDX-License-Identifier: LicenseRef-StigReady-Proprietary
// End-to-end check with the SDK's own client: node scripts/e2e.mjs [url] (default http://127.0.0.1:8787/mcp).
// Calls initialize, tools/list and each tool, and prints a trimmed transcript. Exits non-zero on any failure.
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const url = new URL(process.argv[2] || "http://127.0.0.1:8787/mcp");
const client = new Client({ name: "stigready-e2e", version: "0.0.1" });
const transport = new StreamableHTTPClientTransport(url);
const trim = (s, n = 700) => (s.length > n ? s.slice(0, n) + " ...[" + s.length + " bytes]" : s);
let failed = false;

await client.connect(transport);
const info = client.getServerVersion();
console.log("initialize ->", JSON.stringify({ serverInfo: info, protocol: transport.protocolVersion, capabilities: client.getServerCapabilities() }));
const { tools } = await client.listTools();
console.log("tools/list ->", tools.map((t) => t.name + " [title=" + t.title + ", readOnlyHint=" + t.annotations?.readOnlyHint + "]").join("; "));
const calls = [
  ["search_products", { os: "rhel", os_version: "9", tier: "applied", profile: "stig", limit: 5 }],
  ["search_products", { query: "rocky 9 graviton cis", limit: 3 }],
  ["get_product", { id: "stigapplied-rhel-9-x86_64-stig" }],
  ["get_product", { id: "stigapplied-alma-10-arm64-cis-l1" }],
  ["list_versions", { id: "stigapplied-rhel-10-arm64-cis-l1" }],
  ["list_versions", { tier: "base", os: "ubuntu", available_only: false }],
  ["get_scan_summary", { id: "stigapplied-rhel-9-x86_64-stig" }],
  ["get_scan_summary", { id: "stigapplied-alma-10-arm64-cis-l1" }],
  ["get_scan_summary", { id: "stigapplied-rhel-9-arm64-stig" }],
];
for (const [name, args] of calls) {
  const r = await client.callTool({ name, arguments: args });
  const text = r.content?.[0]?.text ?? "";
  console.log("\n" + name + " " + JSON.stringify(args) + " -> isError=" + !!r.isError + " bytes=" + text.length);
  // The disclaimer is on every response; print it once (first call) and trim the rest.
  let shown = text;
  try { const o = JSON.parse(text); if (name !== calls[0][0] || args !== calls[0][1]) delete o.disclaimer; shown = JSON.stringify(o); } catch {}
  console.log(trim(shown, 900));
  try { JSON.parse(text); } catch { failed = true; }
}
await client.close();
process.exit(failed ? 1 : 0);
