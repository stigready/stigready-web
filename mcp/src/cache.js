// SPDX-FileCopyrightText: 2026 StigReady
// SPDX-License-Identifier: LicenseRef-StigReady-Proprietary
// Fetches one public JSON file from stigready.com and keeps it in memory for about 10 minutes (the site's own
// cache-control max-age=600). A failed or invalid fetch keeps serving the last good copy, marked stale, and is retried
// after a short back-off. A 404 is remembered as "not published" for the same TTL, so a missing file is not refetched
// on every call. Only the public URLs in config.js are ever fetched: never a repository file, a raw GitHub URL or an
// internal snapshot.

export const DEFAULT_TTL_MS = 10 * 60 * 1000;
export const RETRY_AFTER_FAILURE_MS = 30 * 1000;
const DEFAULT_TIMEOUT_MS = 5000;
const DEFAULT_MAX_BYTES = 2 * 1024 * 1024;

export class PublicJsonCache {
  /**
   * @param {string} url public https URL on stigready.com
   * @param {{validate?: (doc: any) => string | null, fetchImpl?: typeof fetch, now?: () => number,
   *          ttlMs?: number, timeoutMs?: number, maxBytes?: number}} [opts]
   */
  constructor(url, opts = {}) {
    this.url = url;
    this.validate = opts.validate ?? (() => null);
    this.fetchImpl = opts.fetchImpl ?? ((...a) => fetch(...a));
    this.now = opts.now ?? (() => Date.now());
    this.ttlMs = opts.ttlMs ?? DEFAULT_TTL_MS;
    this.timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.maxBytes = opts.maxBytes ?? DEFAULT_MAX_BYTES;
    /** @type {{doc: any, fetchedAt: number} | null} last good copy */
    this.good = null;
    /** the answer to give until nextCheck */
    this.last = null;
    this.nextCheck = 0;
    this.inflight = null;
    this.fetches = 0;
  }

  /**
   * @returns {Promise<{state: "ok", doc: any, fetched_at: string, stale: boolean}
   *                  | {state: "not-published", status: number, checked_at: string}>}
   * Throws only when nothing good has ever been fetched and the fetch fails for a reason other than 404/410.
   */
  async get() {
    if (this.last && this.now() < this.nextCheck) return this.last;
    if (!this.inflight) {
      this.inflight = this.refresh().finally(() => { this.inflight = null; });
    }
    return this.inflight;
  }

  ok(stale) {
    return { state: "ok", doc: this.good.doc, fetched_at: new Date(this.good.fetchedAt).toISOString(), stale };
  }

  async refresh() {
    const t = this.now();
    this.fetches += 1;
    let failure;
    try {
      const res = await this.fetchImpl(this.url, {
        headers: { accept: "application/json" },
        redirect: "follow",
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      if (res.status === 404 || res.status === 410) {
        // Not published (yet). A file that was published and is now gone keeps its last good copy, marked stale.
        this.last = this.good ? this.ok(true)
          : { state: "not-published", status: res.status, checked_at: new Date(t).toISOString() };
        this.nextCheck = t + this.ttlMs;
        return this.last;
      }
      if (!res.ok) throw new Error("HTTP " + res.status);
      if (res.url && !res.url.startsWith(this.url.slice(0, this.url.indexOf("/", 8) + 1))) {
        throw new Error("redirected off the site");
      }
      const text = await res.text();
      if (text.length > this.maxBytes) throw new Error("response larger than " + this.maxBytes + " bytes");
      const doc = JSON.parse(text);
      const problem = this.validate(doc);
      if (problem) throw new Error("invalid document: " + problem);
      this.good = { doc, fetchedAt: t };
      this.last = this.ok(false);
      this.nextCheck = t + this.ttlMs;
      return this.last;
    } catch (e) {
      failure = e;
    }
    if (this.good) {
      this.last = this.ok(true);
      this.nextCheck = t + Math.min(RETRY_AFTER_FAILURE_MS, this.ttlMs);
      return this.last;
    }
    if (this.last && this.last.state === "not-published") {
      this.nextCheck = t + Math.min(RETRY_AFTER_FAILURE_MS, this.ttlMs);
      return this.last;
    }
    throw new Error("could not fetch " + this.url + ": " + (failure && failure.message ? failure.message : "error"));
  }
}
