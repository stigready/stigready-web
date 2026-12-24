// SPDX-FileCopyrightText: 2026 StigReady
// SPDX-License-Identifier: LicenseRef-StigReady-Proprietary
// Unit tests for the four tools against fixtures copied from stigready.com.
import test from "node:test";
import assert from "node:assert/strict";
import { ctxFor, catalogDoc } from "./helpers.js";
import { searchProducts, getProduct, listVersions, getScanSummary } from "../src/tools.js";
import { DISCLAIMER, CATALOG_URL } from "../src/config.js";

const IDS = new Set(catalogDoc().products.map((p) => p.line + "-" + p.os_key + "-" + p.arch + "-" + p.profile));
const META = ["source", "catalog_generated", "fetched_at", "disclaimer"];
function meta(body) {
  for (const k of META) assert.ok(body[k], "missing " + k);
  assert.equal(body.source, CATALOG_URL);
  assert.equal(body.catalog_generated, catalogDoc().generated);
  assert.equal(body.disclaimer, DISCLAIMER);
  assert.match(body.disclaimer, /not affiliated with or endorsed by DISA, DoD, NIST or CIS/);
  assert.match(body.disclaimer, /not a certification/);
  assert.match(body.disclaimer, /listing page is the live authority/);
}
const SEARCH_KEYS = ["id", "line", "tier", "os", "arch", "profile", "benchmark", "fips", "version", "availability",
  "marketplace_url", "score", "score_status", "support_until"].sort();

test("search_products: defaults to available images, 20 at a time, with the documented fields", async () => {
  const ctx = await ctxFor();
  const { ok, body } = searchProducts(ctx, {});
  assert.ok(ok); meta(body);
  const available = catalogDoc().products.filter((p) => p.availability === "available").length;
  assert.equal(body.total, available);
  assert.equal(body.returned, 20);
  assert.ok(body.truncated);
  for (const r of body.results) {
    assert.deepEqual(Object.keys(r).sort(), SEARCH_KEYS);
    assert.equal(r.availability, "available");
    assert.match(r.id, /^(stigready|stigapplied)-[a-z0-9.]+-[0-9.]+-(x86_64|arm64)-(base|cis-l1|cis-l2|stig)$/);
    assert.ok(IDS.has(r.id), r.id);
  }
});

test("search_products: available_only false returns every catalog row; limit is capped at 50", async () => {
  const ctx = await ctxFor();
  const all = searchProducts(ctx, { available_only: false, limit: 500 }).body;
  assert.equal(all.total, catalogDoc().products.length);
  assert.equal(all.returned, 50);
  assert.equal(searchProducts(ctx, { available_only: false, limit: 3 }).body.returned, 3);
});

test("search_products: filters by os, os_version, arch, tier, profile, benchmark and fips", async () => {
  const ctx = await ctxFor();
  const b = searchProducts(ctx, { os: "rhel", os_version: "9", tier: "applied", profile: "stig", available_only: false }).body;
  assert.equal(b.total, 2);
  assert.ok(b.results.every((r) => r.os === "RHEL 9" && r.profile === "stig" && r.tier === "applied"));
  const g = searchProducts(ctx, { arch: "arm64", tier: "base", available_only: false, limit: 50 }).body;
  assert.ok(g.total > 0 && g.results.every((r) => r.arch === "arm64" && r.line === "stigready"));
  const l2 = searchProducts(ctx, { benchmark: "level 2", limit: 50 }).body;
  assert.ok(l2.total > 0 && l2.results.every((r) => r.profile === "cis-l2"));
  const fips = searchProducts(ctx, { fips: true, limit: 50, available_only: false }).body;
  assert.ok(fips.results.every((r) => r.fips === true));
  assert.equal(searchProducts(ctx, { os: "windows" }).body.total, 0);
  assert.ok(searchProducts(ctx, { os: "windows" }).body.hint);
});

test("search_products: free-text query matches words and aliases", async () => {
  const ctx = await ctxFor();
  const q = searchProducts(ctx, { query: "rocky 9 graviton cis", available_only: false, limit: 50 }).body;
  assert.ok(q.total > 0);
  assert.ok(q.results.every((r) => r.os === "Rocky Linux 9" && r.arch === "arm64" && r.profile.startsWith("cis")));
  const r9 = searchProducts(ctx, { query: "rhel9 stig", available_only: false }).body;
  // Rocky Linux 9 and AlmaLinux 9 STIG images are scored against the DISA RHEL 9 STIG, so they match too.
  assert.ok(r9.results.some((r) => r.os === "RHEL 9"));
  assert.ok(r9.results.every((r) => r.profile === "stig" && (r.os === "RHEL 9" || r.benchmark === "DISA RHEL 9 STIG")));
});

test("get_product: by id, by evidence cell name and by listing URL; unknown id is an error with suggestions", async () => {
  const ctx = await ctxFor();
  const p = getProduct(ctx, { id: "stigapplied-rocky-9-x86_64-stig" });
  assert.ok(p.ok); meta(p.body);
  const prod = p.body.product;
  assert.equal(prod.score_status, "reported");
  assert.equal(prod.score_text, prod.score.toFixed(1) + "%");
  assert.equal(prod.evidence_url, "https://stigready.com/applied/evidence/rocky-9-x86_64-stig/");
  assert.match(prod.pricing, /\$0\.08\/hr or \$532\/yr/);
  assert.equal(getProduct(ctx, { id: "rocky-9-x86_64-stig" }).body.product.id, "stigapplied-rocky-9-x86_64-stig");
  const byUrl = getProduct(ctx, { marketplace_url: prod.marketplace_url + "?ref=x" });
  assert.equal(byUrl.body.product.id, prod.id);
  const base = getProduct(ctx, { id: catalogDoc().products.filter((x) => x.line === "stigready").map((x) => "stigready-" + x.os_key + "-" + x.arch + "-" + x.profile)[0] }).body.product;
  assert.equal(base.score_status, "not-applicable");
  assert.equal(base.evidence_url, null);
  assert.match(base.pricing, /\$0\.02\/hr or \$149\/yr/);
  const bad = getProduct(ctx, { id: "stigapplied-rhel-9-x86_64-stigg" });
  assert.equal(bad.ok, false); meta(bad.body);
  assert.ok(bad.body.error && bad.body.suggestions.includes("stigapplied-rhel-9-x86_64-stig"));
  assert.equal(getProduct(ctx, {}).ok, false);
});

test("list_versions: current version, listing and evidence version, including pending review", async () => {
  const ctx = await ctxFor();
  const one = listVersions(ctx, { id: "stigapplied-rhel-10-arm64-cis-l1" });
  assert.ok(one.ok); meta(one.body);
  const v = one.body.versions[0];
  assert.equal(v.version, "1.0.7");
  assert.equal(v.evidence_version, "1.0.2");
  assert.equal(v.review_status, "pending-review");
  assert.equal(v.review_note, "The evidence summary for v1.0.7 is pending review and is not published yet. The summary below is for v1.0.2.");
  // A pending-review cell without a note gets the site's own sentence.
  const two = listVersions(ctx, { id: "stigapplied-rhel-10-x86_64-cis-l1" }).body.versions[0];
  assert.equal(two.review_note, "The evidence summary for v1.0.8 is pending review and is not published yet. The summary below is for v1.0.3.");
  const many = listVersions(ctx, { tier: "base", available_only: false, limit: 50 }).body;
  assert.ok(many.total > 0 && many.versions.every((x) => !("evidence_url" in x)));
});

test("list_versions: before evidence.json is published, evidence_url follows the site and a note says why", async () => {
  const ctx = await ctxFor({ evidence: 404 });
  const b = listVersions(ctx, { id: "stigapplied-rocky-9-x86_64-stig" }).body;
  assert.equal(b.versions[0].evidence_url, "https://stigready.com/applied/evidence/rocky-9-x86_64-stig/");
  assert.equal(b.versions[0].evidence_version, undefined);
  assert.match(b.evidence_note, /evidence\.json/);
});

test("get_scan_summary: evidence.json not published yet -> clear message and the evidence page", async () => {
  const ctx = await ctxFor({ evidence: 404 });
  const s = getScanSummary(ctx, { id: "stigapplied-rocky-9-x86_64-stig" });
  assert.ok(s.ok); meta(s.body);
  assert.equal(s.body.status, "evidence-summary-not-published");
  assert.equal(s.body.message, "evidence summary not yet published; see evidence_url");
  assert.equal(s.body.evidence_url, "https://stigready.com/applied/evidence/rocky-9-x86_64-stig/");
  const down = getScanSummary(await ctxFor({ evidence: 500 }), { id: "stigapplied-rocky-9-x86_64-stig" }).body;
  assert.equal(down.status, "evidence-summary-not-published");
});

test("get_scan_summary: a reviewed cell in the published schema", async () => {
  const ctx = await ctxFor();
  const s = getScanSummary(ctx, { id: "stigapplied-rocky-9-x86_64-stig" });
  assert.ok(s.ok); meta(s.body);
  const b = s.body;
  assert.equal(b.openscap.score, 95.7);
  assert.equal(b.openscap.score_status, "reported");
  assert.deepEqual([b.openscap.pass, b.openscap.fail, b.openscap.not_applicable, b.openscap.not_checked], [305, 4, 15, 0]);
  assert.equal(b.exemptions.length, 2);
  assert.deepEqual(Object.keys(b.exemptions[0]).sort(), ["customer_action", "reason_class", "rule", "stig_id", "title"]);
  assert.deepEqual(b.cve.os_pkgs, { critical: 0, high: 1, medium: 7 });
  assert.match(b.sbom_url, /^https:\/\/stigready\.com\/applied\/evidence\/rocky-9-x86_64-stig\/v[0-9.]+\/sbom\.cdx\.json\.gz$/);
  assert.equal(b.signed_digests.length, 2);
  assert.equal(b.review_status, "reviewed");
  assert.equal(b.review_note, undefined);
});

test("get_scan_summary: tolerates a cell with optional fields missing", async () => {
  const ctx = await ctxFor();
  const b = getScanSummary(ctx, { id: "stigapplied-alma-8-arm64-cis-l1" }).body;
  assert.equal(b.evidence_url, "https://stigready.com/applied/evidence/alma-8-arm64-cis-l1/");
  assert.deepEqual(b.exemptions, []);
  assert.equal(b.cve, null);
  assert.equal(b.sbom_url, null);
  assert.equal(b.openscap.score, null); // no number in evidence.json: never invented from the catalog
});

test("get_scan_summary: pending review keeps the site's note; Base and coming-soon images are handled", async () => {
  const ctx = await ctxFor();
  const p = getScanSummary(ctx, { id: "stigapplied-rhel-10-arm64-cis-l1" }).body;
  assert.equal(p.review_status, "pending-review");
  assert.equal(p.review_note, "The evidence summary for v1.0.7 is pending review and is not published yet. The summary below is for v1.0.2.");
  const base = catalogDoc().products.find((x) => x.line === "stigready");
  const b = getScanSummary(ctx, { id: "stigready-" + base.os_key + "-" + base.arch + "-" + base.profile });
  assert.equal(b.ok, false); meta(b.body);
  assert.match(b.body.error, /Base images/);
  const soon = catalogDoc().products.find((x) => x.line === "stigapplied" && x.availability === "coming-soon");
  const c = getScanSummary(ctx, { id: "stigapplied-" + soon.os_key + "-" + soon.arch + "-" + soon.profile }).body;
  assert.equal(c.status, "no-evidence");
  assert.match(c.message, /Coming soon/);
  const v = getScanSummary(ctx, { id: "stigapplied-rocky-9-x86_64-stig", version: "v0.9.9" }).body;
  assert.match(v.version_note, /Only the summary/);
});

test("get_scan_summary: Base rows have no evidence, Applied rows link evidence, all via allow-listed fields", async () => {
  const ctx = await ctxFor();
  const s = getScanSummary(ctx, { id: "stigapplied-rocky-9-x86_64-stig" }).body;
  const allowed = ["source", "catalog_generated", "fetched_at", "sources", "evidence_generated", "evidence_fetched_at",
    "id", "catalog_version", "evidence_version", "evidence_url", "version_url", "review_status", "openscap",
    "exemption_count", "exemptions", "cve", "sbom_url", "signed_digests", "disclaimer"];
  assert.deepEqual(Object.keys(s).filter((k) => !allowed.includes(k)), []);
});
