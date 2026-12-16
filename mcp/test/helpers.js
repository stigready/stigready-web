// SPDX-FileCopyrightText: 2026 StigReady
// SPDX-License-Identifier: LicenseRef-StigReady-Proprietary
// Test helpers: fixtures and a fake fetch, so no test touches the network.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { createCaches, loadContext } from "../src/server.js";

const here = dirname(fileURLToPath(import.meta.url));
export const FIXTURES = join(here, "fixtures");
export const SRC = join(here, "..", "src");
export const catalogDoc = () => JSON.parse(readFileSync(join(FIXTURES, "catalog.json"), "utf8"));
export const evidenceLiveDoc = () => JSON.parse(readFileSync(join(FIXTURES, "evidence-live.json"), "utf8"));
export const evidenceDoc = () => JSON.parse(readFileSync(join(FIXTURES, "evidence.json"), "utf8"));

/** A fetch that answers from a map of URL -> doc | number (an HTTP status) | Error | function. Records each call. */
export function fakeFetch(routes) {
  const calls = [];
  const f = async (url) => {
    calls.push(url);
    let r = routes[url];
    if (typeof r === "function") r = r();
    if (r instanceof Error) throw r;
    if (r === undefined) r = 404;
    if (typeof r === "number") return new Response("{}", { status: r });
    const body = typeof r === "string" ? r : JSON.stringify(r);
    return new Response(body, { status: 200, headers: { "content-type": "application/json" } });
  };
  f.calls = calls;
  return f;
}

export const CAT = "https://stigready.com/catalog.json";
export const EV = "https://stigready.com/applied/evidence/evidence.json";

/** Caches over fixtures: evidence is the fixture, or a status (404 = not published yet). */
export function caches({ catalog = catalogDoc(), evidence = evidenceDoc(), now } = {}) {
  const fetchImpl = fakeFetch({ [CAT]: catalog, [EV]: evidence });
  const c = createCaches({ fetchImpl, ...(now ? { now } : {}) });
  c.fetchImpl = fetchImpl;
  return c;
}

export async function ctxFor(opts, withEvidence = true) {
  return loadContext(caches(opts), withEvidence);
}

/** Every tool call worth making against the fixture catalog: used by the leak and size tests. */
export function allCalls(rows) {
  const calls = [
    ["search_products", {}], ["search_products", { available_only: false, limit: 50 }],
    ["search_products", { limit: 500, available_only: false }], ["search_products", { query: "rhel 9 stig" }],
    ["search_products", { tier: "base" }], ["search_products", { os: "nope" }],
    ["list_versions", { available_only: false, limit: 50 }], ["list_versions", { tier: "applied", available_only: false }],
    ["get_product", { id: "no-such-image" }], ["get_scan_summary", { id: "no-such-image" }],
  ];
  for (const r of rows) {
    calls.push(["get_product", { id: r.id }], ["list_versions", { id: r.id }], ["get_scan_summary", { id: r.id }]);
    if (r.marketplace_url) calls.push(["get_product", { marketplace_url: r.marketplace_url }]);
  }
  return calls;
}
