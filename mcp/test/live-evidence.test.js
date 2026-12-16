// SPDX-FileCopyrightText: 2026 StigReady
// SPDX-License-Identifier: LicenseRef-StigReady-Proprietary
// get_scan_summary against a copy of the live https://stigready.com/applied/evidence/evidence.json (fixtures/evidence-live.json)
// and the live catalog.json fixture: every Applied cell, the site's exact score text, the CVE caveats and pending review.
import test from "node:test";
import assert from "node:assert/strict";
import { ctxFor, catalogDoc, evidenceLiveDoc } from "./helpers.js";
import { getScanSummary, listVersions } from "../src/tools.js";

const ev = evidenceLiveDoc();
const cat = new Map(catalogDoc().products.filter((p) => p.line === "stigapplied")
  .map((p) => [p.os_key + "-" + p.arch + "-" + p.profile, p]));

test("the live evidence.json fixture has the published schema", () => {
  assert.equal(typeof ev.generated, "string");
  assert.ok(ev.cells.length >= 40, String(ev.cells.length));
  for (const c of ev.cells) {
    assert.ok(c.cell && c.evidence_url && c.evidence_version && c.openscap && Array.isArray(c.exemptions), c.cell);
    assert.ok(cat.has(c.cell), "evidence cell not in catalog: " + c.cell);
  }
});

test("every live cell: score and score_text verbatim when the catalog publishes one, else null + pending inventory", async () => {
  const ctx = await ctxFor({ evidence: ev });
  let pending = 0;
  for (const c of ev.cells) {
    const row = cat.get(c.cell);
    const b = getScanSummary(ctx, { id: "stigapplied-" + c.cell }).body;
    assert.equal(b.evidence_version, c.evidence_version, c.cell);
    assert.equal(b.evidence_url, c.evidence_url, c.cell);
    assert.equal(b.evidence_generated, ev.generated);
    if (row.score === null) {
      pending += 1;
      assert.equal(b.openscap.score, null, c.cell);
      assert.equal(b.openscap.score_text, "pending inventory", c.cell);
      assert.equal(b.openscap.score_status, "pending-inventory", c.cell);
    } else {
      assert.equal(b.openscap.score, c.openscap.score, c.cell);
      assert.equal(b.openscap.score_text, c.openscap.score_text, c.cell);
    }
    assert.equal(b.openscap.profile_title, c.openscap.profile_title, c.cell);
    assert.equal(b.openscap.pass, c.openscap.pass, c.cell);
    assert.equal(b.exemption_count, c.exemptions.length, c.cell);
    assert.deepEqual(b.exemptions.map((e) => e.rule), c.exemptions.map((e) => e.rule), c.cell);
    assert.deepEqual(b.exemptions.map((e) => e.title), c.exemptions.map((e) => e.title), c.cell);
    assert.deepEqual(b.exemptions.map((e) => e.customer_action), c.exemptions.map((e) => e.customer_action), c.cell);
    assert.deepEqual(b.signed_digests, c.signed_digests, c.cell);
    assert.equal(b.sbom_url, c.sbom_url, c.cell);
    assert.equal(b.review_status, c.review_status, c.cell);
    if (c.review_status === "pending-review") assert.equal(b.review_note, c.review_note, c.cell);
    if (c.cve) {
      assert.equal(b.cve.os_pkgs_status, c.cve.os_pkgs_status, c.cell);
      assert.deepEqual(b.cve.os_pkgs, c.cve.os_pkgs, c.cell);
      if (c.cve.os_pkgs_note) assert.equal(b.cve.os_pkgs_note, c.cve.os_pkgs_note, c.cell);
    }
  }
  assert.equal(pending, [...cat.values()].filter((p) => p.score === null && p.availability === "available").length);
});

test("a not-assessed CVE scan stays null with the page's caveat, never zeros", async () => {
  const c = ev.cells.find((x) => x.cve && x.cve.os_pkgs_status === "not-assessed");
  assert.ok(c, "fixture has a not-assessed cell");
  const b = getScanSummary(await ctxFor({ evidence: ev }), { id: "stigapplied-" + c.cell }).body;
  assert.equal(b.cve.os_pkgs, null);
  assert.equal(b.cve.os_pkgs_status, "not-assessed");
  assert.equal(b.cve.os_pkgs_note, c.cve.os_pkgs_note);
});

test("list_versions shows the live evidence version and the site's pending-review note", async () => {
  const c = ev.cells.find((x) => x.review_status === "pending-review");
  const v = listVersions(await ctxFor({ evidence: ev }), { id: "stigapplied-" + c.cell }).body.versions[0];
  assert.equal(v.evidence_version, c.evidence_version);
  assert.notEqual(v.version, v.evidence_version);
  assert.equal(v.review_note, c.review_note);
});
