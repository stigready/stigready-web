// SPDX-FileCopyrightText: 2026 StigReady
// SPDX-License-Identifier: LicenseRef-StigReady-Proprietary
// Size: every response stays small (under 32 KB), search caps limit at 50, and a huge evidence cell is trimmed.
import test from "node:test";
import assert from "node:assert/strict";
import { caches, evidenceDoc, evidenceLiveDoc, allCalls } from "./helpers.js";
import { runTool, loadContext } from "../src/server.js";

const LIMIT = 32 * 1024;

for (const [label, evidence] of [["synthetic", evidenceDoc], ["live", evidenceLiveDoc]])
test("every tool call over every catalog image answers in under 32 KB (" + label + " evidence.json)", async () => {
  const c = caches({ evidence: evidence() });
  const ctx = await loadContext(c, true);
  let max = 0;
  for (const [name, args] of allCalls(ctx.catalog.rows)) {
    const r = await runTool(c, name, args);
    const n = Buffer.byteLength(JSON.stringify(r));
    max = Math.max(max, n);
    assert.ok(n < LIMIT, name + " " + JSON.stringify(args) + " is " + n + " bytes");
  }
  assert.ok(max > 1000);
});

test("search limit is capped at 50", async () => {
  const r = await runTool(caches(), "search_products", { available_only: false, limit: 500 });
  const b = JSON.parse(r.content[0].text);
  assert.equal(b.returned, 50);
  assert.equal(b.results.length, 50);
});

test("an evidence cell with hundreds of long exemptions is trimmed, not truncated mid-JSON", async () => {
  const ev = evidenceDoc();
  const c = ev.cells.find((x) => x.cell === "rocky-9-x86_64-stig");
  c.exemptions = Array.from({ length: 300 }, (_, i) => ({
    rule: "rule_" + i, stig_id: "RHEL-09-" + String(100000 + i), reason_class: "reason " + i, customer_action: "x".repeat(3000),
  }));
  const r = await runTool(caches({ evidence: ev }), "get_scan_summary", { id: "stigapplied-rocky-9-x86_64-stig" });
  const text = r.content[0].text;
  assert.ok(Buffer.byteLength(text) < LIMIT, String(text.length));
  const b = JSON.parse(text);
  assert.equal(r.isError, false);
  assert.equal(b.exemption_count, 80);
  assert.ok(b.exemptions.length < 80 && b.exemptions_note);
});
