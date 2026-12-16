// SPDX-FileCopyrightText: 2026 StigReady
// SPDX-License-Identifier: LicenseRef-StigReady-Proprietary
// Withholding: stigready.com prints "pending inventory" for every Applied image whose catalog score is null, and so must
// every tool, whatever evidence.json says.
import test from "node:test";
import assert from "node:assert/strict";
import { ctxFor, catalogDoc, evidenceDoc } from "./helpers.js";
import { searchProducts, getProduct, getScanSummary } from "../src/tools.js";

const nullApplied = catalogDoc().products.filter((p) => p.line === "stigapplied" && p.score === null);
const idOf = (p) => p.line + "-" + p.os_key + "-" + p.arch + "-" + p.profile;

test("the fixture has Applied rows with a withheld (null) score", () => {
  assert.ok(nullApplied.length >= 10, String(nullApplied.length));
});

test("search_products and get_product report pending-inventory, never a number, for each withheld score", async () => {
  const ctx = await ctxFor();
  const all = searchProducts(ctx, { available_only: false, limit: 50, tier: "applied" }).body.results
    .concat(searchProducts(ctx, { available_only: false, limit: 50, tier: "applied", os: "rocky" }).body.results);
  for (const p of nullApplied) {
    const r = all.find((x) => x.id === idOf(p));
    if (r) {
      assert.equal(r.score, null, r.id);
      assert.equal(r.score_status, "pending-inventory", r.id);
    }
    const prod = getProduct(ctx, { id: idOf(p) }).body.product;
    assert.equal(prod.score, null);
    assert.equal(prod.score_status, "pending-inventory");
    assert.equal(prod.score_text, "pending inventory");
  }
});

test("get_scan_summary says pending inventory even when evidence.json carries a number", async () => {
  const ev = evidenceDoc();
  const cell = ev.cells.find((c) => c.cell === "alma-10-arm64-cis-l1");
  assert.equal(typeof cell.openscap.score, "number"); // the fixture deliberately disagrees with the catalog
  const ctx = await ctxFor({ evidence: ev });
  const b = getScanSummary(ctx, { id: "stigapplied-alma-10-arm64-cis-l1" }).body;
  assert.equal(b.openscap.score, null);
  assert.equal(b.openscap.score_text, "pending inventory");
  assert.equal(b.openscap.score_status, "pending-inventory");
  assert.ok(!JSON.stringify(b).includes(String(cell.openscap.score)), "the withheld number must not appear anywhere");
});

test("get_scan_summary before evidence.json: withheld score is pending inventory, published score is the number", async () => {
  const ctx = await ctxFor({ evidence: 404 });
  for (const p of nullApplied) {
    const b = getScanSummary(ctx, { id: idOf(p) }).body;
    assert.equal(b.score, null);
    assert.equal(b.score_text, "pending inventory");
    assert.equal(b.score_status, "pending-inventory");
  }
  const scored = catalogDoc().products.find((p) => p.line === "stigapplied" && p.score !== null && p.availability === "available");
  assert.equal(getScanSummary(ctx, { id: idOf(scored) }).body.score, scored.score);
});

test("a catalog score that evidence.json withholds is not reported either", async () => {
  const ctx = await ctxFor();
  const b = getScanSummary(ctx, { id: "stigapplied-rhel-9-x86_64-stig" }).body;
  assert.equal(b.openscap.score, null);
  assert.equal(b.openscap.score_text, "pending inventory");
});
