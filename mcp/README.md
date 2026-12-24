<!-- SPDX-FileCopyrightText: 2026 StigReady -->
<!-- SPDX-License-Identifier: LicenseRef-StigReady-Proprietary -->
# StigReady catalog MCP server

A public, read-only [Model Context Protocol](https://modelcontextprotocol.io) server so AI assistants can answer
"which STIG-hardened RHEL 9 AMI should I use?" from StigReady's own public catalog, with listing links and build-evidence
summaries. Not part of the website: `_config.yml` excludes `mcp/` and CINC `web-mcp-not-published` proves GitHub Pages
does not publish it.

## Data (public only)

| Source | Use |
|---|---|
| `https://stigready.com/catalog.json` | every tool (required) |
| `https://stigready.com/applied/evidence/evidence.json` | `get_scan_summary`, evidence versions; optional until it is published |

Each file is cached in memory for 10 minutes (the site's `max-age=600`). A failed fetch keeps the last good copy
(the response says `stale: true`) and retries after 30 s. A 404 on `evidence.json` means "not published yet": the scan
tool then answers "evidence summary not yet published; see evidence_url". Nothing else is ever read: no repository
file, no raw GitHub URL, no Marketplace snapshot, no secrets, no database.

## Tools

All four are `readOnlyHint: true` with a `title`. Every response carries `source`, `catalog_generated`, `fetched_at` and
`disclaimer` (not affiliated with DISA/DoD/NIST/CIS; scores are not certification; the listing page is the live authority).
Output fields are allow-listed; `id` is `<line>-<os_key>-<arch>-<profile>`, e.g. `stigapplied-rhel-9-x86_64-stig`.

| Tool | In | Out |
|---|---|---|
| `search_products` | `query, os, os_version, arch, tier, profile, benchmark, fips, available_only (true), limit (20, max 50)` | `total, returned, results[]` |
| `get_product` | `id` or `marketplace_url` | `product` with `score_status`, `score_text`, `evidence_url`, `pricing`, `notes` |
| `list_versions` | `id`/`marketplace_url`, or the search filters | `versions[]`: catalog version, listing, evidence version and review status |
| `get_scan_summary` | `id`, `version?` | OpenSCAP score and rule counts, exemptions, CVE counts, SBOM, signed digests |

Withholding mirrors the site: an Applied image whose catalog score is `null` is `score_status: "pending-inventory"`
("pending inventory") in every tool, even if `evidence.json` carried a number. Pending-review evidence keeps the site's
note. Base images are `not-applicable` (not scored).

An output guard (`src/leak.js`) refuses any response containing an AMI ID, a 12-digit account ID, an internal host name
or a 100.64.0.0/10 address. Responses stay under 32 KB.

## Run and test

```bash
cd mcp
npm ci --ignore-scripts
npm test                          # node --test: tools, withholding, cache, size, HTTP, leak (no network)
MCP_LEAK_SEED=1 node --test test/leak.test.js   # must FAIL: proves the leak test detects a seeded leak
npm run test:coverage             # the same tests + Node coverage report; fails below the floor
                                  # (lines 90%, branches 85%, functions 88%; over the src/ files the tests load)
npm run audit                     # npm audit --audit-level=high (asks the npm registry)
npm start                         # http://127.0.0.1:8787/mcp, fetching the live stigready.com catalog
node scripts/e2e.mjs              # SDK client: initialize, tools/list and each tool against the local server
```

CI: CINC controls `web-mcp-*` in `validate` (`cinc/profiles/stigready-web/controls/mcp_server.rb`) run the same tests
with the pinned Node, install from `package-lock.json` (`scripts/ci-install.sh`), and check the seeded leak run fails.
`web-mcp-coverage` runs the coverage report with that floor and fails `validate` on a regression. Dependency
vulnerabilities in `mcp/package-lock.json` are checked offline by Trivy in the CI `scan` job; `npm run audit` is for
local online checks, because the Cairn PR runners have no network for the npm registry.

## Layout

- `src/config.js`: the public URLs and fixed text. `src/cache.js`: fetch + 10-minute cache + last good copy.
- `src/tools.js`: the four tools, pure functions over the parsed catalog. `src/server.js`: MCP tool registration.
- `src/http.js`: Web-standard handler (stateless streamable HTTP, JSON responses, CORS).
  `src/handler.js`: AWS Lambda function URL entry. `src/local.js`: local server.

Stack: Node.js 22+ and the official `@modelcontextprotocol/sdk` (`WebStandardStreamableHTTPServerTransport`, stateless,
`enableJsonResponse`), `zod` for input schemas; exact versions, `package-lock.json`.

Hosting: `terraform/` (AWS Lambda function URL; README there has the exact plan/apply commands). Not done here (each needs the owner's OK): MCP registry or Claude/ChatGPT directory listings, `llms.txt` changes, DNS.
