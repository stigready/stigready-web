// SPDX-FileCopyrightText: 2026 StigReady
// SPDX-License-Identifier: LicenseRef-StigReady-Proprietary
// Leak test: no tool output, and no string the server code can serve, may carry an AMI ID, a 12-digit AWS account ID or
// an internal host name / tailnet address. MCP_LEAK_SEED=1 runs the same assertions over a seeded bad catalog and
// evidence file, and MUST fail: CINC control web-mcp-leak-seed-fails runs it that way and expects a non-zero exit.
import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { findLeaks, LEAK_PATTERNS } from "../src/leak.js";
import { caches as fixtureCaches, catalogDoc, evidenceDoc, evidenceLiveDoc, allCalls, SRC } from "./helpers.js";
import { runTool, toCallResult, loadContext } from "../src/server.js";
import { TOOL_FUNCTIONS } from "../src/tools.js";

const SEEDED = process.env.MCP_LEAK_SEED === "1";
const BAD = {
  "ami-id": "ami-0123456789abcdef0",
  "aws-account-id": "123456789012",
  "host-consul": "cairn.service.consul",
  "host-internal": "builder.internal",
  "host-qemu": "qemu-build-07",
  "host-ultron": "ultron",
  "host-tailnet": "box.tail1234.ts.net",
  "cgnat-address": "100.101.102.103",
};

function inputs() {
  const catalog = catalogDoc();
  const evidence = evidenceDoc();
  if (SEEDED) {
    // Values a bad upstream file could carry in fields the allow-list keeps.
    const p = catalog.products.find((x) => x.os_key === "rocky-9" && x.arch === "x86_64" && x.profile === "stig" && x.line === "stigapplied");
    p.os = "Rocky Linux 9 " + BAD["ami-id"] + " " + BAD["aws-account-id"];
    const c = evidence.cells.find((x) => x.cell === "rocky-9-x86_64-stig");
    c.exemptions[0].customer_action = "ssh " + BAD["host-consul"] + " via " + BAD["cgnat-address"] + " on " + BAD["host-tailnet"];
    c.openscap.profile = BAD["host-qemu"] + " " + BAD["host-ultron"] + " " + BAD["host-internal"];
  }
  return { catalog, evidence };
}

test("each leak pattern catches its seeded sample", () => {
  for (const { name } of LEAK_PATTERNS) {
    const hits = findLeaks("x " + BAD[name] + " y");
    assert.ok(hits.some((h) => h.name === name), name + " missed " + BAD[name]);
  }
  assert.deepEqual(Object.keys(BAD).sort(), LEAK_PATTERNS.map((p) => p.name).sort());
});

test("leak patterns do not fire on what the catalog legitimately holds", () => {
  const ok = ["2026-12-16T08:43:13.723Z", "prodview-legomgpozhorc", "1.0.10", "0f".repeat(32), "a1b2c3d4e5f6".repeat(5),
    "1234567890123", "100.63.1.1", "100.128.0.1", "stigready.com", "RHEL-09-611200", "xccdf_org.ssgproject.content_profile_stig"];
  for (const s of ok) assert.deepEqual(findLeaks(s), [], s);
});

test("no tool output leaks, for every tool over every catalog image" + (SEEDED ? " (SEEDED: must fail)" : ""), async () => {
  const { catalog, evidence } = inputs();
  const ctx = await loadContext(fixtureCaches({ catalog, evidence }), true);
  const ctxNoEv = await loadContext(fixtureCaches({ catalog, evidence: 404 }), true);
  const ctxLive = await loadContext(fixtureCaches({ catalog, evidence: evidenceLiveDoc() }), true);
  const leaks = [];
  for (const c of [ctx, ctxNoEv, ctxLive]) {
    for (const [name, args] of allCalls(c.catalog.rows)) {
      const { body } = TOOL_FUNCTIONS[name](c, args);
      for (const h of findLeaks(JSON.stringify(body))) leaks.push(name + " " + JSON.stringify(args) + ": " + h.name + " " + h.match);
    }
  }
  const kinds = [...new Set(leaks.map((l) => l.split(": ").pop().split(" ")[0]))].sort();
  assert.deepEqual(leaks.slice(0, 20), [], "leaks in tool output (" + leaks.length + ", kinds: " + kinds.join(" ") + "):\n" + leaks.slice(0, 20).join("\n"));
});

test("the output guard withholds a response that matches a leak pattern", async () => {
  const r = toCallResult(true, { note: "see " + BAD["ami-id"] });
  assert.equal(r.isError, true);
  assert.match(r.content[0].text, /withheld by the output guard/);
  assert.deepEqual(findLeaks(r.content[0].text), []);
  // End to end through runTool with a poisoned catalog.
  const catalog = catalogDoc();
  catalog.products[0].os = "AlmaLinux 10 " + BAD["host-consul"];
  const out = await runTool(fixtureCaches({ catalog }), "search_products", { available_only: false, limit: 50 });
  assert.equal(out.isError, true);
});

test("served strings in the server code carry no leak pattern and name no non-public source", () => {
  // leak.js is excluded: it names the patterns it looks for and serves nothing.
  const files = readdirSync(SRC).filter((f) => f.endsWith(".js") && f !== "leak.js");
  assert.ok(files.length >= 6, files.join(","));
  const bad = [];
  for (const f of files) {
    const text = readFileSync(join(SRC, f), "utf8");
    for (const h of findLeaks(text)) bad.push(f + ": " + h.name + " " + h.match);
    for (const forbidden of ["applied-evidence.json", "raw.githubusercontent", "marketplace-live", "marketplace-sync", "api.github.com"]) {
      if (text.includes(forbidden)) bad.push(f + ": names " + forbidden);
    }
    for (const m of text.matchAll(/https?:\/\/[^\s"'\x60)]+/g)) {
      if (!/^https:\/\/(stigready\.com(\/|$)|aws\.amazon\.com\/marketplace\/pp\/)/.test(m[0]) && !/^http:\/\/127\.0\.0\.1:/.test(m[0])) {
        bad.push(f + ": URL " + m[0]);
      }
    }
  }
  assert.deepEqual(bad, []);
});
