// SPDX-FileCopyrightText: 2026 StigReady
// SPDX-License-Identifier: LicenseRef-StigReady-Proprietary
// The four tools' logic, free of any MCP or HTTP code so it can be tested against fixtures.
// Output is allow-listed field by field: no source object is ever passed through, and every string is length-capped.
import {
  SITE, CATALOG_URL, EVIDENCE_JSON_URL, EVIDENCE_INDEX_URL, MARKETPLACE_PREFIX, DISCLAIMER, SCORE_PENDING_TEXT,
  PRICING, TIER_NOTES, CONTACT_NOTE, SEARCH_DEFAULT_LIMIT, SEARCH_MAX_LIMIT,
} from "./config.js";

export const MAX_RESPONSE_BYTES = 30 * 1024;

const LINES = { stigready: "base", stigapplied: "applied" };
const ARCHES = new Set(["x86_64", "arm64"]);
const PROFILES = new Set(["base", "cis-l1", "cis-l2", "stig"]);
const AVAILABILITY = new Set(["available", "coming-soon"]);
const ID_RE = /^[a-z0-9][a-z0-9._-]{2,80}$/;
const OS_KEY_RE = /^[a-z][a-z0-9]*-[0-9][0-9.]*$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}(?:[T ][0-9:.]+(?:Z|[+-]\d{2}:?\d{2}| UTC)?)?$/;
const SHA256_RE = /^[0-9a-f]{64}$/;

// ---- small allow-list helpers ----------------------------------------------------------------------------------
function str(v, max = 200) {
  if (typeof v !== "string") return null;
  const s = v.replace(/[\u0000-\u001f\u007f]/g, " ").trim();
  if (!s) return null;
  return s.length > max ? s.slice(0, max - 1) + "\u2026" : s;
}
function num(v) {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}
function count(v) {
  return Number.isInteger(v) && v >= 0 && v < 1e7 ? v : null;
}
function bool(v) {
  return typeof v === "boolean" ? v : null;
}
function date(v) {
  const s = str(v, 40);
  return s && DATE_RE.test(s) ? s : null;
}
function siteUrl(v) {
  const s = str(v, 300);
  return s && s.startsWith(SITE + "/") && !/[\s"'<>]/.test(s) ? s : null;
}
function marketplaceUrl(v) {
  const s = str(v, 200);
  return s && s.startsWith(MARKETPLACE_PREFIX) && /^https:\/\/aws\.amazon\.com\/marketplace\/pp\/prodview-[a-z0-9]+$/.test(s)
    ? s : null;
}
function version(v) {
  const s = str(v, 30);
  return s && /^[0-9][0-9A-Za-z.+-]*$/.test(s) ? s : null;
}

// ---- catalog ---------------------------------------------------------------------------------------------------
export function rowId(r) {
  return r.line + "-" + r.os_key + "-" + r.arch + "-" + r.profile;
}
export function cellOf(r) {
  return r.os_key + "-" + r.arch + "-" + r.profile;
}

/** One catalog.json row, allow-listed. Returns null for a row that does not have the catalog's shape. */
export function shapeRow(raw) {
  if (!raw || typeof raw !== "object") return null;
  const line = raw.line;
  if (!(line in LINES) || !ARCHES.has(raw.arch) || !PROFILES.has(raw.profile)) return null;
  if (typeof raw.os_key !== "string" || !OS_KEY_RE.test(raw.os_key)) return null;
  const score = num(raw.score);
  const row = {
    id: "",
    line,
    tier: LINES[line],
    os: str(raw.os, 60),
    os_key: raw.os_key,
    arch: raw.arch,
    profile: raw.profile,
    benchmark: str(raw.benchmark, 80),
    fips: bool(raw.fips),
    version: version(raw.version),
    availability: AVAILABILITY.has(raw.availability) ? raw.availability : str(raw.availability, 30),
    marketplace_url: marketplaceUrl(raw.marketplace_url),
    score: score !== null && score >= 0 && score <= 100 ? score : null,
    score_status: "reported",
    boot_verified: bool(raw.boot_verified),
    support_until: date(raw.support_until),
  };
  row.id = rowId(row);
  if (!ID_RE.test(row.id)) return null;
  if (row.tier === "base") row.score_status = row.score === null ? "not-applicable" : "reported";
  else row.score_status = row.score === null ? "pending-inventory" : "reported";
  return row;
}

export function scoreText(row) {
  if (row.score_status === "pending-inventory") return SCORE_PENDING_TEXT;
  if (row.score_status === "not-applicable") return "not applicable (Base images are not scored)";
  return row.score.toFixed(1) + "%";
}

/** Validates catalog.json and returns its rows, or a reason it is unusable. */
export function parseCatalog(doc) {
  if (!doc || typeof doc !== "object" || !Array.isArray(doc.products)) return { error: "no products list" };
  if (doc.products.length === 0 || doc.products.length > 2000) return { error: "products list empty or too long" };
  const rows = [];
  const seen = new Set();
  for (const raw of doc.products) {
    const r = shapeRow(raw);
    if (r && !seen.has(r.id)) {
      seen.add(r.id);
      rows.push(r);
    }
  }
  if (rows.length === 0) return { error: "no usable rows" };
  return { rows, generated: date(doc.generated), schema: num(doc.schema) };
}
export function validateCatalog(doc) {
  const p = parseCatalog(doc);
  return p.error ?? null;
}

// ---- evidence.json ---------------------------------------------------------------------------------------------
export function parseEvidence(doc) {
  if (!doc || typeof doc !== "object" || !Array.isArray(doc.cells)) return { error: "no cells list" };
  if (doc.cells.length > 2000) return { error: "cells list too long" };
  const byCell = new Map();
  for (const c of doc.cells) {
    if (!c || typeof c !== "object") continue;
    const cell = str(c.cell, 80);
    if (!cell || !ID_RE.test(cell)) continue;
    byCell.set(cell, c);
  }
  return { byCell, generated: date(doc.generated) };
}
export function validateEvidence(doc) {
  const p = parseEvidence(doc);
  return p.error ?? null;
}

// ---- the response envelope -------------------------------------------------------------------------------------
/** source, catalog_generated, fetched_at and the disclaimer: on every response, success or error. */
export function envelope(ctx, body, extra = {}) {
  const out = {
    source: CATALOG_URL,
    catalog_generated: ctx.catalog ? ctx.catalog.generated : null,
    fetched_at: ctx.catalog ? ctx.catalog.fetched_at : null,
    ...extra,
  };
  if (ctx.catalog && ctx.catalog.stale) {
    out.stale = true;
    out.stale_note = "stigready.com could not be reached just now; this answer uses the last good copy fetched at " +
      ctx.catalog.fetched_at + ".";
  }
  return { ...out, ...body, disclaimer: DISCLAIMER };
}

// ---- filters shared by search_products and list_versions -------------------------------------------------------
const OS_ALIASES = {
  rhel: "rhel red hat redhat enterprise linux",
  rocky: "rocky rockylinux linux",
  alma: "alma almalinux linux",
  amazon: "amazon linux al2023 al",
  ubuntu: "ubuntu canonical",
};
function words(s) {
  return String(s || "").toLowerCase().split(/[^a-z0-9._]+/).filter(Boolean);
}
function splitAlnum(w) {
  // "rhel9" -> rhel, 9; "l1" stays (letters then digits only when the letter run is 3+ long)
  const m = /^([a-z]{3,})([0-9][0-9.]*)$/.exec(w);
  return m ? [m[1], m[2]] : [w];
}
function haystack(r) {
  const fam = r.os_key.split("-")[0];
  const ver = r.os_key.slice(fam.length + 1);
  // Not the id or line: "stigready"/"stigapplied" would make every row a prefix match for "stig".
  const parts = [r.os, r.os_key, fam, ver, r.arch, r.profile, r.benchmark, r.tier, r.availability,
    OS_ALIASES[fam] || "", r.fips ? "fips" : "",
    r.arch === "arm64" ? "graviton aarch64 arm" : "x86 amd64 intel",
    r.profile === "cis-l1" ? "cis level 1 l1" : r.profile === "cis-l2" ? "cis level 2 l2" : r.profile === "stig" ? "stig disa" : "base",
    r.tier === "applied" ? "applied remediated scored" : "base layout"];
  return new Set(parts.flatMap(words).flatMap((w) => [w, ...w.split(/[._-]/)]));
}
function tokenMatches(hay, tok) {
  if (hay.has(tok)) return true;
  if (tok.length >= 3) for (const w of hay) if (w.startsWith(tok)) return true;
  return false;
}

export function filterRows(rows, a = {}) {
  const q = a.query ? words(a.query).flatMap(splitAlnum).flatMap((w) => [w]) : [];
  const osToks = a.os ? words(a.os).flatMap(splitAlnum) : [];
  const osVersion = a.os_version ? String(a.os_version).trim().toLowerCase() : null;
  const bench = a.benchmark ? String(a.benchmark).trim().toLowerCase() : null;
  const availableOnly = a.available_only !== false;
  return rows.filter((r) => {
    if (availableOnly && r.availability !== "available") return false;
    if (a.arch && r.arch !== a.arch) return false;
    if (a.tier && r.tier !== a.tier) return false;
    if (a.profile && r.profile !== a.profile) return false;
    if (typeof a.fips === "boolean" && r.fips !== a.fips) return false;
    if (osVersion && r.os_key.slice(r.os_key.indexOf("-") + 1) !== osVersion) return false;
    if (bench && !(r.benchmark || "").toLowerCase().includes(bench)) return false;
    if (osToks.length) {
      const fam = r.os_key.split("-")[0];
      const osHay = new Set([...words(r.os), ...words(r.os_key.replace("-", " ")), ...words(OS_ALIASES[fam] || "")]);
      if (!osToks.every((t) => tokenMatches(osHay, t))) return false;
    }
    if (q.length) {
      const hay = haystack(r);
      if (!q.every((t) => tokenMatches(hay, t))) return false;
    }
    return true;
  });
}

function clampLimit(limit, def = SEARCH_DEFAULT_LIMIT) {
  const n = Number.isInteger(limit) ? limit : def;
  return Math.max(1, Math.min(SEARCH_MAX_LIMIT, n));
}

function summaryRow(r) {
  return {
    id: r.id, line: r.line, tier: r.tier, os: r.os, arch: r.arch, profile: r.profile, benchmark: r.benchmark,
    fips: r.fips, version: r.version, availability: r.availability, marketplace_url: r.marketplace_url,
    score: r.score, score_status: r.score_status, support_until: r.support_until,
  };
}

// ---- evidence lookups ------------------------------------------------------------------------------------------
/** The evidence page for an Applied row: from evidence.json when published, else the site's rule (every available
 *  Applied listing has a page at /applied/evidence/<os_key>-<arch>-<profile>/). */
function evidenceFor(ctx, r) {
  if (r.tier !== "applied") return null;
  const ev = ctx.evidence && ctx.evidence.state === "ok" ? ctx.evidence : null;
  const c = ev ? ev.byCell.get(cellOf(r)) : null;
  if (c) {
    const reviewStatus = c.review_status === "pending-review" ? "pending-review"
      : c.review_status === "reviewed" ? "reviewed" : null;
    return {
      cell: cellOf(r),
      raw: c,
      evidence_url: siteUrl(c.evidence_url) || EVIDENCE_INDEX_URL + cellOf(r) + "/",
      evidence_version: version(c.evidence_version),
      version_url: siteUrl(c.version_url),
      review_status: reviewStatus,
      review_note: reviewStatus === "pending-review" ? (str(c.review_note, 400) || pendingNote(r, c)) : null,
    };
  }
  if (ev || r.availability !== "available") return null;
  return { cell: cellOf(r), raw: null, evidence_url: EVIDENCE_INDEX_URL + cellOf(r) + "/" };
}
// The site's own sentence (scripts/build-evidence-pages.py pending_note), used only when evidence.json omits it.
function pendingNote(r, c) {
  const cv = version(c.catalog_version) || r.version;
  const evv = version(c.evidence_version);
  return "The evidence summary for v" + cv + " is pending review and is not published yet. The summary below is for v" +
    evv + ".";
}

// ---- lookups by id / listing URL -------------------------------------------------------------------------------
function findRow(ctx, a) {
  const rows = ctx.catalog.rows;
  if (a.id) {
    const id = String(a.id).trim().toLowerCase();
    let r = rows.find((x) => x.id === id);
    // Accept the evidence cell name (os_key-arch-profile) for an Applied image.
    if (!r) r = rows.find((x) => x.tier === "applied" && cellOf(x) === id);
    if (r) return { row: r };
    return { error: "No catalog image has id \"" + str(String(a.id), 90) + "\".", suggestions: suggest(rows, id) };
  }
  if (a.marketplace_url) {
    const u = String(a.marketplace_url).trim().split(/[?#]/)[0].replace(/\/+$/, "");
    const r = rows.find((x) => x.marketplace_url && x.marketplace_url === u);
    if (r) return { row: r };
    return { error: "No catalog image lists that AWS Marketplace URL.", suggestions: [] };
  }
  return { error: "Give id (from search_products) or marketplace_url.", suggestions: [] };
}
function suggest(rows, id) {
  const toks = id.split(/[^a-z0-9.]+/).filter(Boolean);
  return rows
    .map((r) => ({ id: r.id, n: toks.filter((t) => r.id.split(/[-_]/).includes(t) || r.id.includes(t)).length }))
    .filter((x) => x.n > 0)
    .sort((a, b) => b.n - a.n)
    .slice(0, 5)
    .map((x) => x.id);
}

// ---- the tools -------------------------------------------------------------------------------------------------
export function searchProducts(ctx, a = {}) {
  const limit = clampLimit(a.limit);
  const hits = filterRows(ctx.catalog.rows, a);
  const results = hits.slice(0, limit).map(summaryRow);
  const body = { total: hits.length, returned: results.length, results };
  if (hits.length > results.length) body.truncated = "Showing " + results.length + " of " + hits.length + "; narrow the filters or raise limit (max " + SEARCH_MAX_LIMIT + ").";
  if (!hits.length) body.hint = "No match. Try fewer filters, available_only: false for coming-soon images, or tier/profile/os alone.";
  body.score_note = "score is the published OpenSCAP score; score_status \"pending-inventory\" means stigready.com shows \"" +
    SCORE_PENDING_TEXT + "\" for it, and \"not-applicable\" is a Base image (not scored).";
  return { ok: true, body: envelope(ctx, body) };
}

export function getProduct(ctx, a = {}) {
  const f = findRow(ctx, a);
  if (f.error) return { ok: false, body: envelope(ctx, { error: f.error, suggestions: f.suggestions }) };
  const r = f.row;
  const ev = evidenceFor(ctx, r);
  const product = {
    ...summaryRow(r),
    os_key: r.os_key,
    boot_verified: r.boot_verified,
    score_text: scoreText(r),
    evidence_url: ev ? ev.evidence_url : null,
    pricing: PRICING[r.tier],
    notes: [TIER_NOTES[r.tier], CONTACT_NOTE],
  };
  if (r.availability !== "available") product.notes.unshift("Coming soon: not on AWS Marketplace yet (no listing URL).");
  if (ev && ev.review_status === "pending-review") product.review_note = ev.review_note;
  return { ok: true, body: envelope(ctx, { product }) };
}

export function listVersions(ctx, a = {}) {
  let rows;
  if (a.id || a.marketplace_url) {
    const f = findRow(ctx, a);
    if (f.error) return { ok: false, body: envelope(ctx, { error: f.error, suggestions: f.suggestions }) };
    rows = [f.row];
  } else {
    rows = filterRows(ctx.catalog.rows, a);
  }
  const limit = clampLimit(a.limit);
  const versions = rows.slice(0, limit).map((r) => {
    const v = { id: r.id, version: r.version, availability: r.availability, marketplace_url: r.marketplace_url };
    const ev = evidenceFor(ctx, r);
    if (ev) {
      v.evidence_url = ev.evidence_url;
      if (ev.evidence_version) v.evidence_version = ev.evidence_version;
      if (ev.version_url) v.evidence_version_url = ev.version_url;
      if (ev.review_status) v.review_status = ev.review_status;
      if (ev.review_note) v.review_note = ev.review_note;
    }
    return v;
  });
  const body = {
    total: rows.length,
    returned: versions.length,
    versions,
    note: "Only the current catalog version and the published evidence version are public; full version history is " +
      "not. The listing page is the live authority for the version on sale.",
  };
  if (!(ctx.evidence && ctx.evidence.state === "ok")) {
    body.evidence_note = "evidence_version appears once " + EVIDENCE_JSON_URL + " is published; until then see each evidence_url.";
  }
  return { ok: true, body: envelope(ctx, body) };
}

function shapeOpenscap(r, raw) {
  const o = raw && typeof raw === "object" ? raw : {};
  const out = {
    score: null,
    score_status: "reported",
    score_text: null,
    pass: count(o.pass),
    fail: count(o.fail),
    not_applicable: count(o.not_applicable),
    not_checked: count(o.not_checked),
    ssg_version: str(o.ssg_version, 40),
    profile: str(o.profile, 200),
    profile_title: str(o.profile_title, 200),
    scanned_at: date(o.scanned_at),
  };
  // Withholding: the catalog decides. A null catalog score is "pending inventory" whatever evidence.json says, and a
  // score is never computed (not from pass/fail, not from the catalog): only evidence.json's own number and text pass.
  const evScore = num(o.score);
  if (r.score === null || o.score_status === "pending-inventory" || evScore === null) {
    out.score_status = "pending-inventory";
    out.score_text = SCORE_PENDING_TEXT;
  } else {
    out.score = evScore;
    out.score_text = str(o.score_text, 40);
  }
  return out;
}
function shapeExemptions(list, actionMax) {
  if (!Array.isArray(list)) return [];
  return list.slice(0, 80).filter((x) => x && typeof x === "object").map((x) => {
    return {
      rule: str(x.rule, 120),
      title: str(x.title, 200),
      stig_id: str(x.stig_id, 40),
      reason_class: str(x.reason_class, 160),
      customer_action: str(x.customer_action, actionMax),
    };
  });
}
const OS_PKGS_STATUS = new Set(["not-assessed", "reported", "lower-bound"]);
function shapeCve(raw) {
  if (!raw || typeof raw !== "object") return null;
  const p = raw.os_pkgs && typeof raw.os_pkgs === "object" ? raw.os_pkgs : null;
  const out = {
    scanner: str(raw.scanner, 60),
    scanned_at: date(raw.scanned_at),
    // null when the page shows no count (os_pkgs_status "not-assessed"); never filled in with zeros.
    os_pkgs: p ? { critical: count(p.critical), high: count(p.high), medium: count(p.medium) } : null,
    os_pkgs_status: OS_PKGS_STATUS.has(raw.os_pkgs_status) ? raw.os_pkgs_status : (p ? "reported" : "not-assessed"),
  };
  const note = str(raw.os_pkgs_note, 600);
  if (note) out.os_pkgs_note = note;
  return out;
}
function shapeDigests(list) {
  if (!Array.isArray(list)) return [];
  return list.slice(0, 20).filter((d) => d && SHA256_RE.test(String(d.sha256)))
    .map((d) => ({ name: str(d.name, 120), sha256: d.sha256 }));
}

export function getScanSummary(ctx, a = {}) {
  const f = findRow(ctx, a);
  if (f.error) return { ok: false, body: envelope(ctx, { error: f.error, suggestions: f.suggestions }) };
  const r = f.row;
  const sources = [CATALOG_URL, EVIDENCE_JSON_URL];
  if (r.tier !== "applied") {
    return { ok: false, body: envelope(ctx, { id: r.id, error: "Base images are not remediated or scored, so they have no OpenSCAP evidence. Use an Applied image (tier: applied)." }, { sources }) };
  }
  const evState = ctx.evidence ? ctx.evidence.state : "unavailable";
  if (evState !== "ok") {
    const url = r.availability === "available" ? EVIDENCE_INDEX_URL + cellOf(r) + "/" : EVIDENCE_INDEX_URL;
    return {
      ok: true,
      body: envelope(ctx, {
        id: r.id,
        status: "evidence-summary-not-published",
        message: evState === "not-published"
          ? "evidence summary not yet published; see evidence_url"
          : "evidence summary could not be fetched just now; see evidence_url",
        evidence_url: url,
        catalog_version: r.version,
        score: r.score,
        score_status: r.score_status,
        score_text: scoreText(r),
      }, { sources }),
    };
  }
  const ev = evidenceFor(ctx, r);
  if (!ev || !ev.raw) {
    return {
      ok: true,
      body: envelope(ctx, {
        id: r.id,
        status: "no-evidence",
        message: r.availability === "available"
          ? "No evidence summary is published for this image yet; see the evidence index."
          : "Coming soon: no evidence is published until the image is on AWS Marketplace.",
        evidence_url: EVIDENCE_INDEX_URL,
        score: r.score,
        score_status: r.score_status,
        score_text: scoreText(r),
      }, { sources, evidence_generated: ctx.evidence.generated, evidence_fetched_at: ctx.evidence.fetched_at }),
    };
  }
  const c = ev.raw;
  const build = (actionMax, maxEx) => {
    const exemptions = shapeExemptions(c.exemptions, actionMax);
    const s = {
      id: r.id,
      catalog_version: r.version,
      evidence_version: ev.evidence_version,
      evidence_url: ev.evidence_url,
      version_url: ev.version_url,
      review_status: ev.review_status,
      openscap: shapeOpenscap(r, c.openscap),
      exemption_count: exemptions.length,
      exemptions: exemptions.slice(0, maxEx),
      cve: shapeCve(c.cve),
      sbom_url: siteUrl(c.sbom_url),
      signed_digests: shapeDigests(c.signed_digests),
    };
    if (ev.review_note) s.review_note = ev.review_note;
    if (exemptions.length > maxEx) s.exemptions_note = "Showing " + maxEx + " of " + exemptions.length + " exemptions; the full list is on evidence_url.";
    if (a.version && version(String(a.version).replace(/^v/, "")) !== ev.evidence_version) {
      s.version_note = "Only the summary for v" + ev.evidence_version + " is published here; other versions are on evidence_url.";
    }
    return envelope(ctx, s, { sources, evidence_generated: ctx.evidence.generated, evidence_fetched_at: ctx.evidence.fetched_at });
  };
  // Keep the response small: shorten customer actions, then list fewer exemptions (the page has them all).
  for (const [actionMax, maxEx] of [[1200, 80], [600, 80], [400, 80], [200, 40], [120, 20], [80, 10]]) {
    const body = build(actionMax, maxEx);
    if (JSON.stringify(body).length <= MAX_RESPONSE_BYTES - 2048) return { ok: true, body };
  }
  return { ok: true, body: build(60, 5) };
}

export const TOOL_FUNCTIONS = {
  search_products: searchProducts,
  get_product: getProduct,
  list_versions: listVersions,
  get_scan_summary: getScanSummary,
};
