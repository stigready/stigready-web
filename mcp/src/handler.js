// SPDX-FileCopyrightText: 2026 StigReady
// SPDX-License-Identifier: LicenseRef-StigReady-Proprietary
// AWS Lambda entry point for a function URL (payload format 2.0, BUFFERED invoke mode).
import { handleRequest } from "./http.js";
import { createCaches } from "./server.js";

// Module scope: a warm function keeps its catalog cache (about 10 minutes) and last good copy between invocations.
const caches = createCaches();
// Coarse metrics only: method names, tool names, ok/error, duration. Never arguments, headers or addresses.
const log = (o) => console.log(JSON.stringify(o));

export async function handler(event) {
  const h = event.headers || {};
  const http = (event.requestContext && event.requestContext.http) || {};
  const method = (http.method || "GET").toUpperCase();
  const host = h.host || h.Host || "localhost";
  const qs = event.rawQueryString ? "?" + event.rawQueryString : "";
  const headers = new Headers();
  for (const [k, v] of Object.entries(h)) if (typeof v === "string") headers.set(k, v);
  let body;
  if (event.body != null && method !== "GET" && method !== "HEAD") {
    body = event.isBase64Encoded ? Buffer.from(event.body, "base64").toString("utf8") : event.body;
  }
  const request = new Request("https://" + host + (event.rawPath || "/") + qs, { method, headers, body });
  const res = await handleRequest(request, caches, log);
  const out = { statusCode: res.status, headers: {}, body: res.body ? await res.text() : "" };
  res.headers.forEach((v, k) => { out.headers[k] = v; });
  return out;
}
