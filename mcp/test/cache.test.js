// SPDX-FileCopyrightText: 2026 StigReady
// SPDX-License-Identifier: LicenseRef-StigReady-Proprietary
// The ~10 minute cache, its last good copy and the not-published (404) state.
import test from "node:test";
import assert from "node:assert/strict";
import { PublicJsonCache, DEFAULT_TTL_MS, RETRY_AFTER_FAILURE_MS } from "../src/cache.js";
import { validateCatalog } from "../src/tools.js";
import { createCaches } from "../src/server.js";
import { fakeFetch, catalogDoc, CAT, EV } from "./helpers.js";
import { runTool } from "../src/server.js";

function clock(start = 1_800_000_000_000) {
  const c = { t: start };
  c.now = () => c.t;
  return c;
}

test("TTL is about 10 minutes and hits inside it do not refetch", async () => {
  assert.equal(DEFAULT_TTL_MS, 600000);
  const clk = clock();
  const f = fakeFetch({ [CAT]: catalogDoc() });
  const c = new PublicJsonCache(CAT, { fetchImpl: f, now: clk.now, validate: validateCatalog });
  const a = await c.get();
  assert.equal(a.state, "ok");
  assert.equal(a.stale, false);
  clk.t += DEFAULT_TTL_MS - 1;
  await c.get();
  assert.equal(f.calls.length, 1);
  clk.t += 2;
  await c.get();
  assert.equal(f.calls.length, 2);
});

test("a failed refresh keeps the last good copy, marked stale, and retries after a short back-off", async () => {
  const clk = clock();
  let mode = "ok";
  const doc = catalogDoc();
  const f = fakeFetch({ [CAT]: () => (mode === "ok" ? doc : mode === "500" ? 500 : mode === "throw" ? new Error("ECONNRESET") : mode === "junk" ? "{not json" : { products: [] }) });
  const c = new PublicJsonCache(CAT, { fetchImpl: f, now: clk.now, validate: validateCatalog });
  const first = await c.get();
  for (const m of ["500", "throw", "junk", "invalid"]) {
    mode = m;
    clk.t += DEFAULT_TTL_MS + 1;
    const r = await c.get();
    assert.equal(r.state, "ok", m);
    assert.equal(r.stale, true, m);
    assert.equal(r.doc, first.doc, m);
    assert.equal(r.fetched_at, first.fetched_at, m);
    const n = f.calls.length;
    clk.t += RETRY_AFTER_FAILURE_MS - 1;
    await c.get();
    assert.equal(f.calls.length, n, "no refetch inside the back-off (" + m + ")");
  }
  mode = "ok";
  clk.t += RETRY_AFTER_FAILURE_MS + 1;
  const back = await c.get();
  assert.equal(back.stale, false);
  assert.notEqual(back.fetched_at, first.fetched_at);
});

test("nothing good yet and the fetch fails: get() throws (the tool answers with an error envelope)", async () => {
  const c = new PublicJsonCache(CAT, { fetchImpl: fakeFetch({ [CAT]: 503 }), validate: validateCatalog });
  await assert.rejects(() => c.get(), /could not fetch/);
  const caches = createCaches({ fetchImpl: fakeFetch({ [CAT]: 503 }) });
  const r = await runTool(caches, "search_products", {});
  assert.equal(r.isError, true);
  const body = JSON.parse(r.content[0].text);
  assert.match(body.error, /could not be fetched/);
  assert.ok(body.disclaimer && body.source === CAT);
});

test("404 is 'not published', cached for the TTL; once published it is used; if it vanishes the last copy stays", async () => {
  const clk = clock();
  let status = 404;
  const f = fakeFetch({ [EV]: () => (status === 404 ? 404 : { cells: [] }) });
  const c = new PublicJsonCache(EV, { fetchImpl: f, now: clk.now });
  assert.equal((await c.get()).state, "not-published");
  clk.t += 1000;
  assert.equal((await c.get()).state, "not-published");
  assert.equal(f.calls.length, 1);
  status = 200;
  clk.t += DEFAULT_TTL_MS;
  assert.equal((await c.get()).state, "ok");
  status = 404;
  clk.t += DEFAULT_TTL_MS + 1;
  const r = await c.get();
  assert.equal(r.state, "ok");
  assert.equal(r.stale, true);
});

test("concurrent calls share one fetch", async () => {
  const f = fakeFetch({ [CAT]: catalogDoc() });
  const c = new PublicJsonCache(CAT, { fetchImpl: f, validate: validateCatalog });
  await Promise.all([c.get(), c.get(), c.get(), c.get()]);
  assert.equal(f.calls.length, 1);
});

test("a stale answer says so in the response envelope", async () => {
  const clk = clock();
  let up = true;
  const caches = createCaches({ fetchImpl: fakeFetch({ [CAT]: () => (up ? catalogDoc() : 500) }), now: clk.now });
  await runTool(caches, "search_products", {});
  up = false;
  clk.t += DEFAULT_TTL_MS + 1;
  const body = JSON.parse((await runTool(caches, "search_products", {})).content[0].text);
  assert.equal(body.stale, true);
  assert.match(body.stale_note, /last good copy/);
});

test("only the two public stigready.com URLs are ever fetched", async () => {
  const f = fakeFetch({ [CAT]: catalogDoc() });
  const caches = createCaches({ fetchImpl: f });
  for (const t of ["search_products", "get_product", "list_versions", "get_scan_summary"]) {
    await runTool(caches, t, { id: "stigapplied-rocky-9-x86_64-stig" });
  }
  assert.deepEqual([...new Set(f.calls)].sort(), [EV, CAT].sort());
});
