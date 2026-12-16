#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 StigReady
# SPDX-License-Identifier: LicenseRef-StigReady-Proprietary
# Installs the MCP server's packages from mcp/package-lock.json, for CI (CINC web-mcp-*) and packaging.
#
#   mcp/scripts/ci-install.sh <node-binary> [dir]     dir defaults to this script's mcp/ directory
#
# npm ci only (every tarball checked against its sha512 integrity in the lock), install scripts never run. A mirror npm
# cache ($MIRROR_DIR, /opt/mirror, /mnt/stigready/mirror: npm/) offline first, as scripts/render/setup.sh does, then
# the registry. Anything that cannot be had exits non-zero.
set -euo pipefail
node=${1:?usage: ci-install.sh <node-binary> [dir]}
dir=${2:-"$(cd "$(dirname "$0")/.." && pwd)"}
npm="$(dirname "$node")/npm"
[ -x "$npm" ] || npm=npm
export PATH="$(dirname "$node"):$PATH"
npm_config_cache="$(mktemp -d)"
export npm_config_cache npm_config_update_notifier=false
done_ci=
for d in "${MIRROR_DIR:-}" /opt/mirror /mnt/stigready/mirror; do
  [ -n "$d" ] && [ -d "$d/npm" ] || continue
  cache=$(mktemp -d)
  cp -R "$d/npm/." "$cache/"
  if (cd "$dir" && "$npm" ci --ignore-scripts --no-audit --no-fund --offline --cache "$cache") >&2; then
    done_ci="$d/npm"; rm -rf "$cache"; break
  fi
  rm -rf "$cache"
  echo "mcp install: $d/npm does not hold the whole lock; trying the next source" >&2
done
if [ -z "$done_ci" ]; then
  (cd "$dir" && "$npm" ci --ignore-scripts --no-audit --no-fund) >&2
  done_ci=registry
fi
echo "mcp install: packages from ${done_ci} (node $("$node" --version))" >&2
