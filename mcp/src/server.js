// SPDX-FileCopyrightText: 2026 StigReady
// SPDX-License-Identifier: LicenseRef-StigReady-Proprietary
// The MCP server: four read-only tools over the public catalog. A new McpServer is built per request (stateless
// streamable HTTP); the two caches are module singletons, so a warm Lambda keeps its catalog between calls.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { PublicJsonCache } from "./cache.js";
import { CATALOG_URL, EVIDENCE_JSON_URL, DISCLAIMER, SEARCH_MAX_LIMIT } from "./config.js";
import {
  TOOL_FUNCTIONS, MAX_RESPONSE_BYTES, envelope, parseCatalog, parseEvidence, validateCatalog, validateEvidence,
} from "./tools.js";
import { findLeaks } from "./leak.js";

export const SERVER_INFO = { name: "stigready-catalog", title: "StigReady catalog", version: "0.1.0" };

export function createCaches(opts = {}) {
  return {
    catalog: new PublicJsonCache(CATALOG_URL, { validate: validateCatalog, ...opts }),
    evidence: new PublicJsonCache(EVIDENCE_JSON_URL, { validate: validateEvidence, ...opts }),
  };
}

const parsed = new WeakMap();
function memo(doc, fn) {
  if (!parsed.has(doc)) parsed.set(doc, fn(doc));
  return parsed.get(doc);
}

/** The catalog (required) and, for the tools that use it, evidence.json (optional). */
export async function loadContext(caches, withEvidence) {
  const ctx = { catalog: null, evidence: null };
  const c = await caches.catalog.get();
  if (c.state !== "ok") throw new Error("catalog.json is not published");
  const p = memo(c.doc, parseCatalog);
  ctx.catalog = { rows: p.rows, generated: p.generated, fetched_at: c.fetched_at, stale: c.stale };
  if (withEvidence) {
    try {
      const e = await caches.evidence.get();
      if (e.state === "ok") {
        const ep = memo(e.doc, parseEvidence);
        ctx.evidence = { state: "ok", byCell: ep.byCell, generated: ep.generated, fetched_at: e.fetched_at, stale: e.stale };
      } else {
        ctx.evidence = { state: "not-published" };
      }
    } catch {
      ctx.evidence = { state: "unavailable" };
    }
  }
  return ctx;
}

/** Serializes a tool result, refusing anything that matches a leak pattern or is too large. */
export function toCallResult(ok, body, log = () => {}) {
  let text = JSON.stringify(body);
  const leaks = findLeaks(text);
  if (leaks.length) {
    log({ m: "guard", kind: leaks.map((l) => l.name).join(",") });
    text = JSON.stringify({ error: "This response was withheld by the output guard.", source: CATALOG_URL, disclaimer: DISCLAIMER });
    return { content: [{ type: "text", text }], isError: true };
  }
  if (text.length > MAX_RESPONSE_BYTES) {
    text = JSON.stringify({ error: "Response too large; narrow the request.", source: CATALOG_URL, disclaimer: DISCLAIMER });
    return { content: [{ type: "text", text }], isError: true };
  }
  return { content: [{ type: "text", text }], isError: !ok };
}

/** Runs one tool by name against the caches (no MCP framing): used by the server and the tests. */
export async function runTool(caches, name, args = {}, log = () => {}) {
  const fn = TOOL_FUNCTIONS[name];
  const t0 = Date.now();
  let ctx;
  try {
    ctx = await loadContext(caches, name !== "search_products");
  } catch {
    log({ m: "tool", tool: name, ok: false, why: "catalog-unavailable", ms: Date.now() - t0 });
    return toCallResult(false, envelope({ catalog: null }, {
      error: "stigready.com/catalog.json could not be fetched just now. Try again shortly, or open https://stigready.com/.",
    }), log);
  }
  const res = fn(ctx, args);
  log({ m: "tool", tool: name, ok: res.ok, ms: Date.now() - t0 });
  return toCallResult(res.ok, res.body, log);
}

const ID = z.string().min(3).max(100)
  .describe("Image id from search_products, <line>-<os_key>-<arch>-<profile>, e.g. stigapplied-rhel-9-x86_64-stig.");
const LISTING = z.string().url().max(200).describe("AWS Marketplace listing URL (https://aws.amazon.com/marketplace/pp/prodview-...).");
const FILTERS = {
  query: z.string().max(200).optional().describe("Free text, e.g. \"rhel 9 stig graviton\"."),
  os: z.string().max(60).optional().describe("OS family or name: rhel, rocky, alma, ubuntu, amazon, \"RHEL 9\"."),
  os_version: z.string().max(20).optional().describe("OS version only: 8, 9, 10, 24.04, 2023."),
  arch: z.enum(["x86_64", "arm64"]).optional(),
  tier: z.enum(["base", "applied"]).optional().describe("base: layout and cloud hardening, unscored. applied: CIS/STIG remediated and scored."),
  profile: z.enum(["base", "cis-l1", "cis-l2", "stig"]).optional(),
  benchmark: z.string().max(80).optional().describe("Substring of the benchmark name, e.g. \"CIS Level 2\"."),
  fips: z.boolean().optional(),
  available_only: z.boolean().optional().describe("Default true: only images on AWS Marketplace now. false adds coming-soon."),
  limit: z.number().int().min(1).max(500).optional().describe("Default 20, capped at " + SEARCH_MAX_LIMIT + "."),
};
const RO = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };
const NOTE = " Data is informational, from stigready.com's public catalog; the AWS Marketplace listing is the live authority.";

export function buildServer(caches, log = () => {}) {
  const server = new McpServer(SERVER_INFO, {
    capabilities: { tools: {} },
    instructions: "Read-only StigReady catalog: STIG and CIS hardened AMIs (Base and Applied tiers) on AWS Marketplace, " +
      "with versions, listing links and published OpenSCAP build-evidence summaries. " + DISCLAIMER,
  });
  server.registerTool("search_products", {
    title: "Search StigReady images",
    description: "Find StigReady hardened AMIs by OS, version, architecture, tier, profile, benchmark or FIPS. Returns ids " +
      "for the other tools, listing URLs and the published score (or \"pending inventory\")." + NOTE,
    inputSchema: FILTERS,
    annotations: { title: "Search StigReady images", ...RO },
  }, async (args) => runTool(caches, "search_products", args, log));
  server.registerTool("get_product", {
    title: "Get a StigReady image",
    description: "One StigReady image in full: catalog row, score status, evidence page, tier pricing and notes. Give id or marketplace_url." + NOTE,
    inputSchema: { id: ID.optional(), marketplace_url: LISTING.optional() },
    annotations: { title: "Get a StigReady image", ...RO },
  }, async (args) => runTool(caches, "get_product", args, log));
  server.registerTool("list_versions", {
    title: "List current StigReady versions",
    description: "The current published version per image, with its listing and (for Applied) the published evidence version. " +
      "Give id or marketplace_url for one image, or the search filters for several." + NOTE,
    inputSchema: { id: ID.optional(), marketplace_url: LISTING.optional(), ...FILTERS },
    annotations: { title: "List current StigReady versions", ...RO },
  }, async (args) => runTool(caches, "list_versions", args, log));
  server.registerTool("get_scan_summary", {
    title: "Get a StigReady scan summary",
    description: "Build evidence for an Applied image: OpenSCAP score (or \"pending inventory\"), rule counts, exemptions with " +
      "customer actions, CVE counts, SBOM link and signed digests, from stigready.com's published evidence." + NOTE,
    inputSchema: { id: ID, version: z.string().max(30).optional().describe("Optional; only the published evidence version is summarized.") },
    annotations: { title: "Get a StigReady scan summary", ...RO },
  }, async (args) => runTool(caches, "get_scan_summary", args, log));
  return server;
}
