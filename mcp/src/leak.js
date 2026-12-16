// SPDX-FileCopyrightText: 2026 StigReady
// SPDX-License-Identifier: LicenseRef-StigReady-Proprietary
// What must never appear in anything this server returns: AWS AMI IDs, 12-digit AWS account IDs and internal host
// names or tailnet/CGNAT addresses. Used by the output guard (server.js) on every response and by test/leak.test.js.
// This file is not served text: it names the patterns it looks for.

export const LEAK_PATTERNS = [
  { name: "ami-id", re: /\bami-[0-9a-f]{8,17}\b/i },
  // A bare 12-digit number (an AWS account ID), not part of a longer number or a hex digest.
  { name: "aws-account-id", re: /(?<![0-9A-Za-z])[0-9]{12}(?![0-9A-Za-z])/ },
  { name: "host-consul", re: /\.consul\b/i },
  { name: "host-internal", re: /\.internal\b/i },
  { name: "host-qemu", re: /\bqemu-/i },
  { name: "host-ultron", re: /ultron/i },
  { name: "host-tailnet", re: /\.ts\.net\b/i },
  // 100.64.0.0/10 (Tailscale and carrier-grade NAT): 100.64.x.x to 100.127.x.x.
  { name: "cgnat-address", re: /(?<![0-9.])100\.(?:6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]{1,3}\.[0-9]{1,3}(?![0-9])/ },
];

/** @returns {{name: string, match: string}[]} every pattern that matches, with its first match. */
export function findLeaks(text) {
  const s = typeof text === "string" ? text : JSON.stringify(text);
  const hits = [];
  for (const { name, re } of LEAK_PATTERNS) {
    const m = re.exec(s);
    if (m) hits.push({ name, match: m[0] });
  }
  return hits;
}
