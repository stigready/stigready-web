// SPDX-FileCopyrightText: 2026 StigReady
// SPDX-License-Identifier: LicenseRef-StigReady-Proprietary
// Local HTTP server for development and end-to-end tests: node src/local.js (PORT, default 8787, on 127.0.0.1).
import { createServer } from "node:http";
import { handleRequest } from "./http.js";
import { createCaches } from "./server.js";

const caches = createCaches();
const port = Number(process.env.PORT || 8787);
const log = process.env.MCP_QUIET ? () => {} : (o) => console.error(JSON.stringify(o));

createServer(async (req, res) => {
  try {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) if (typeof v === "string") headers.set(k, v);
    const method = req.method || "GET";
    const body = method === "GET" || method === "HEAD" ? undefined : Buffer.concat(chunks);
    const response = await handleRequest(new Request("http://127.0.0.1:" + port + req.url, { method, headers, body }), caches, log);
    const out = Buffer.from(response.body ? await response.arrayBuffer() : new ArrayBuffer(0));
    const h = {};
    response.headers.forEach((v, k) => { h[k] = v; });
    res.writeHead(response.status, h);
    res.end(out);
  } catch {
    res.writeHead(500, { "content-type": "application/json" });
    res.end('{"error":"internal"}');
  }
}).listen(port, "127.0.0.1", () => console.error("stigready-catalog MCP on http://127.0.0.1:" + port + "/mcp"));
