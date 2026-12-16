#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 StigReady
# SPDX-License-Identifier: LicenseRef-StigReady-Proprietary
# Builds the Lambda deployment zip: src/, package.json and the production packages from package-lock.json.
#
#   mcp/scripts/package.sh [node-binary]      writes mcp/build/function.zip (terraform var package_path) and prints it
#
# Packages come from npm ci (integrity-checked, no install scripts) via scripts/ci-install.sh, into a staging copy.
# The zip is reproducible: sorted entries with a fixed timestamp, so an unchanged tree gives the same
# source_code_hash and terraform plans no change.
set -euo pipefail
mcp="$(cd "$(dirname "$0")/.." && pwd)"
node=${1:-"$(command -v node)"}
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/app" "$mcp/build"
cp -R "$mcp/src" "$mcp/package.json" "$mcp/package-lock.json" "$stage/app/"
bash "$mcp/scripts/ci-install.sh" "$node" "$stage/app"
# The function needs only its runtime packages; drop npm's own metadata and docs to keep the zip small.
rm -f "$stage/app/node_modules/.package-lock.json"
out="$mcp/build/function.zip"
"$node" -e '
const { readdirSync, statSync } = require("fs");
const { join, relative } = require("path");
const root = process.argv[1];
const walk = (d) => readdirSync(d).sort().flatMap((n) => { const p = join(d, n); return statSync(p).isDirectory() ? walk(p) : [relative(root, p)]; });
process.stdout.write(walk(root).join("\n") + "\n");
' "$stage/app" > "$stage/files.txt"
rm -f "$out"
(cd "$stage/app" && find . -exec touch -h -d "2026-01-01T00:00:00Z" {} + && zip -q -X -D "$out" -@ < "$stage/files.txt")
echo "$out ($(du -h "$out" | cut -f1), sha256 $(sha256sum "$out" | cut -c1-16)...)" >&2
echo "$out"
