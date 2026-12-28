#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 StigReady
# SPDX-License-Identifier: LicenseRef-StigReady-Proprietary
"""Build the public evidence summary pages for StigReady Applied: one page per product and version, and an index.

Input: config/applied-evidence.json, written by scripts/extract-applied-evidence.py from the release store (never by
hand), and catalog.json. Output:

  applied/evidence/index.html                                every Applied version, its score and its page
  applied/evidence/<os_key>-<arch>-<profile>/v<version>/index.html
  applied/evidence/<os_key>-<arch>-<profile>/v<version>/sbom.cdx.json.gz   the bundle's CycloneDX SBOM, gzip -n
  applied/evidence/evidence.json                             the same summaries as JSON (schema 1), one entry per cell

evidence.json is built from the same records with the same withholding rules as the pages: a score catalog.json
withholds (null) is null there too, with score_status "pending-inventory"; a pending-review cell keeps the reviewed
evidence version and the product page's note; a CVE count the page does not show is null. Every field is copied into
an allow-listed output explicitly.

A page shows only what the bundle shows: the OpenSCAP score and counts, scan time, SSG profile and version, each
exemption with its reason and the customer action, refined values, CVE counts by severity with the scan date, the SBOM
and the signed manifest's digests. The full ARF and HTML reports, the per-CVE list and the build logs stay on request.

It refuses (exit 1, every reason printed) to build from a record that is not fit to publish: an extract problem, a
version or score that differs from catalog.json, an exemption class it has no public label for, a FIPS flag on a
non-STIG profile, a CVE scan where the scanner cannot assess the OS, or published text that names something internal.

    python3 scripts/build-evidence-pages.py           # write the pages
    python3 scripts/build-evidence-pages.py --check   # exit 1 if any page differs from what the input produces
    python3 scripts/build-evidence-pages.py --sbom-dir <extract out>/sbom   # also (re)write the SBOM downloads
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import html
import io
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / "config" / "applied-evidence.json"
OUT = ROOT / "applied" / "evidence"
SITE = "https://stigready.com"

# Public wording for each exemption class in the build record. A class with no entry stops the build: a new class is
# a new public statement and is worded here, in review, not passed through.
CLASS_LABEL = {
    "aws-marketplace-conflict": "AWS Marketplace policy: you complete it after launch",
    "smartcard-cac": "Smart card / CAC: needs your PKI",
    "remote-log-offload": "Remote log offload: needs your log server",
    "derivative-os": "Check names Red Hat: cannot apply to this distribution",
    "owner-cloud-usability": "Cloud usability: you configure it after launch",
}
PROFILE_NAME = {"cis-l1": "CIS Benchmark Level 1", "cis-l2": "CIS Benchmark Level 2"}
# The STIG name depends on the OS: DISA publishes STIGs for RHEL 8/9 and
# Ubuntu 24.04; Rocky and AlmaLinux are scored with the RHEL STIG content; the RHEL 10 content is SSG's RHEL 10 STIG
# profile. An os_key with no entry stops the build.
STIG_NAME = {
    "rhel-8": "DISA STIG", "rhel-9": "DISA STIG", "ubuntu-24.04": "DISA STIG",
    "rocky-8": "with DISA RHEL 8 STIG", "alma-8": "with DISA RHEL 8 STIG",
    "rocky-9": "with DISA RHEL 9 STIG", "alma-9": "with DISA RHEL 9 STIG",
    "rhel-10": "STIG", "rocky-10": "with RHEL 10 STIG",
}
OS_LONG = {"rhel": "Red Hat Enterprise Linux", "rocky": "Rocky Linux", "alma": "AlmaLinux", "ubuntu": "Ubuntu"}
# In the build's scan mode Trivy detects these releases' OS packages but matches no (or not all) advisories, and
# whether it can assess them is not established, so the OS count is withheld or shown as a lower bound. Language
# packages (Go binaries) are still counted.
OS_NOT_ASSESSED = ("rhel-10", "rocky-10", "alma-10")
# Releases whose CVE matching did not run in the build: genuine RHEL 10 shipped under the scan's gate deferral until Grype
# took over its OS packages (2026-10-31). Under the deferral Trivy still lists the SSM agent's Go binaries as targets with
# 0 findings, but matched nothing (the same binaries read 4 fixable High on Rocky Linux and AlmaLinux 10), so neither
# the OS packages nor the Go binaries were assessed. The extract does not carry the deferral record, so this keys on the
# release and the scan date; a record of one of these releases scanned on or after the end date stops the build until
# it is reviewed (fail closed).
CVE_MATCHING_DEFERRED = {"rhel-10": "2026-10-31"}
# Releases where an OS-package count of zero has been reviewed and is published. Rocky Linux and AlmaLinux advisories
# list only fixed CVEs, so a patched image reads zero. Anywhere else a zero stops the build (fail closed): it is more
# likely a scanner that cannot see the OS than an image with no known CVEs.
OS_ZERO_REVIEWED = ("rocky-8", "rocky-9", "alma-8", "alma-9")
FIXED_ONLY_FAMILIES = ("rocky", "alma")
# Packages that install Go binaries. Trivy reports their CVEs only in a lang-pkgs result; with no such result the page
# says language packages were not assessed. A cell may leave that sentence out only once it is reviewed and listed here.
GO_BINARY_PACKAGES = ("amazon-ssm-agent",)
LANG_ABSENT_REVIEWED: tuple[str, ...] = ()
LANG_NOT_ASSESSED = ("Language packages (such as the AWS Systems Manager agent's Go binaries): not assessed by this "
                     "scan.")
OS_MATCHING_DEFERRED = "Not assessed. CVE matching was not run on {osn} packages in this build's scan."
# stigready-web#99 review (image-security, deferred to the scan-gap issue): an SBOM can omit amazon-ssm-agent although
# the agent is installed and its Go binaries were scanned (security/policy.yml shipped_watch.required_sbom_packages). The
# signed SBOM cannot be edited, so the page says so: a CVE tool fed that SBOM alone misses the agent's CVEs.
SBOM_OMITS_AGENT = ("This SBOM does not list the amazon-ssm-agent package, although the AWS Systems Manager agent is "
                    "installed in the image: its Go binaries are among the language packages counted under CVE scan "
                    "above. A CVE tool that reads only this SBOM will not report the agent's CVEs.")
SBOM_OMITS_AGENT_UNASSESSED = ("This SBOM does not list the amazon-ssm-agent package, although the AWS Systems Manager "
                               "agent is installed in the image. A CVE tool that reads only this SBOM will not report the "
                               "agent's CVEs.")
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
LISTING_PREFIX = "https://aws.amazon.com/marketplace/"
SEVERITIES = ("critical", "high", "medium", "low", "unknown")
# Published text must not carry these (internal records, hosts, paths). Mirrors the published-paths control.
INTERNAL = re.compile(
    r"stigready/(?:stigforge|claude-agents|stigready|stigvalidated|cairn|build-reports)(?![\w-])"
    r"|\b(?:stigforge|stigready|stigvalidated|claude-agents|cairn)#\d+|\b[Dd]ecision\s+0\d{3}\b"
    r"|\b[Oo]wner(?:\s+decision|\s+direction|,?\s*20\d\d-\d\d-\d\d)|\.consul\b|/mnt/|\bqemu-\d|192\.168\."
    r"|\bami-[0-9a-f]{8,}\b|GovCloud|FedRAMP|\bATO\b|FIPS[ -]validated|FIPS 140-[23] validated|co-sell|\bFTR\b", re.I)

NON_AFFILIATION = ("Not affiliated with or endorsed by DISA, DoD, NIST, CIS, Red Hat, Canonical, Amazon, the Rocky "
                   "Enterprise Software Foundation, or the AlmaLinux OS Foundation.")
TRADEMARKS = (
    "All trademarks are the property of their respective owners. Red Hat®, Red Hat Enterprise Linux® and Ansible® are "
    "trademarks of Red Hat, Inc. Ubuntu® is a trademark of Canonical Ltd. Amazon Web Services, AWS, AWS Marketplace, "
    "Graviton and Amazon Linux are trademarks of Amazon.com, Inc. or its affiliates. Rocky Linux is a trademark of the "
    "Rocky Enterprise Software Foundation. AlmaLinux is a trademark of the AlmaLinux OS Foundation. Linux is the "
    "registered trademark of Linus Torvalds in the U.S. and other countries. CIS® and CIS Benchmarks™ are trademarks "
    "of the Center for Internet Security, Inc. StigReady does not provide commercial licenses for Red Hat products.")
CSP = ("default-src 'self'; script-src 'self' https://www.googletagmanager.com; style-src 'self'; "
       "font-src 'self'; img-src 'self' data: https://www.google-analytics.com https://*.google-analytics.com "
       "https://www.googletagmanager.com; connect-src 'self' https://www.google-analytics.com "
       "https://*.google-analytics.com https://*.analytics.google.com https://www.googletagmanager.com; "
       "object-src 'none'; base-uri 'self'; form-action 'self'")

problems: list[str] = []


def e(s) -> str:
    return html.escape("" if s is None else str(s), quote=True)


def prose(s) -> str:
    """Escape record text, then show its `code` spans as code (the build record writes commands in backticks)."""
    return re.sub(r"`([^`<>]+)`", r"<code>\1</code>", e(s))


def utc(ts: str | None) -> str:
    """ISO timestamp (any offset, nanoseconds allowed) -> 'YYYY-MM-DD HH:MM UTC'."""
    if not ts:
        return "unknown"
    m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?(Z|[+-]\d\d:\d\d)?$", ts)
    if not m:
        return e(ts)
    off = m.group(2) or "+00:00"
    dt = datetime.fromisoformat(m.group(1) + ("+00:00" if off == "Z" else off)).astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%d %H:%M UTC")


def os_long(os_key: str) -> str:
    fam, _, ver = os_key.partition("-")
    return f"{OS_LONG.get(fam, fam)} {ver}"


def profile_label(c: dict) -> str:
    if c["profile"] == "stig":
        return STIG_NAME[c["os_key"]]
    return PROFILE_NAME[c["profile"]]


def image_label(c: dict) -> str:
    """'RHEL 9 DISA STIG', 'Rocky Linux 9 with DISA RHEL 9 STIG', 'RHEL 10 STIG', 'Ubuntu 24.04 CIS Benchmark Level 1'."""
    return f"{c['os']} {profile_label(c)}"


def product_name(c: dict) -> str:
    return f"StigReady Applied {image_label(c)} ({c['arch']})"


def page_rel(c: dict) -> str:
    return f"applied/evidence/{c['cell']}/v{c['version']}/"


def product_rel(c: dict) -> str:
    """The product's stable page: what its AWS Marketplace listing links, whatever version it sells."""
    return f"applied/evidence/{c['cell']}/"


def accounts(regex: str | None) -> list[str] | None:
    m = re.fullmatch(r"\^\(([\w|.-]+)\)\$", regex or "")
    return m.group(1).split("|") if m else None


# The 1200x630 share card every page names as og:image / twitter:image (summary_large_image).
CARD = f"{SITE}/assets/og-card.png"
CARD_W, CARD_H = 1200, 630
# StigReady Applied's hourly software fee, as index.html states it ("$0.08/hr"); main() refuses to build if the home page
# no longer says it, so the Offer price in JSON-LD cannot drift from the site's own price.
APPLIED_HOURLY_USD = "0.08"
# Search-result limits the SEO/AEO baseline (2026-12-11) holds every page to; main() refuses a page over either.
MAX_TITLE = 60
MAX_DESC = 160
ORG = {"@type": "Organization", "@id": f"{SITE}/#organization", "name": "StigReady", "url": f"{SITE}/"}


def jsonld(nodes: list[dict]) -> str:
    """One JSON-LD block. An application/ld+json block is data, not script: the page CSP needs no hash for it
    (scripts/csp-script-hashes.py skips JSON types). '<' is escaped so no text can close the element."""
    doc = {"@context": "https://schema.org", "@graph": nodes}
    return json.dumps(doc, ensure_ascii=False, indent=2).replace("<", "\\u003c")


def first_fit(limit: int, *options: str) -> str:
    """The first wording within the limit; the last is used (and refused by main()) if none fits."""
    return next((o for o in options if len(o) <= limit), options[-1])


def breadcrumb(*trail: tuple[str, str]) -> dict:
    """BreadcrumbList from (name, site-relative path) pairs; the home page is always first."""
    items = [("StigReady", ""), *trail]
    return {"@type": "BreadcrumbList",
            "itemListElement": [{"@type": "ListItem", "position": i, "name": n, "item": f"{SITE}/{p}"}
                                for i, (n, p) in enumerate(items, 1)]}


def product_node(c: dict, row: dict, rel_path: str, desc: str, version: bool) -> dict:
    """schema.org Product for one image, from the build record and catalog.json only. An Offer appears only for a
    row catalog.json marks available, with its own AWS Marketplace listing URL; its price is the hourly Applied fee index.html states (APPLIED_HOURLY_USD)."""
    node: dict = {"@type": "Product", "@id": f"{SITE}/{rel_path}#product", "name": product_name(c),
                  "description": desc, "url": f"{SITE}/{rel_path}", "brand": {"@type": "Brand", "name": "StigReady"},
                  "category": "Hardened Amazon Machine Image", "image": CARD}
    if version:
        node["additionalProperty"] = [
            {"@type": "PropertyValue", "name": "Version", "value": c["version"]}]
        # A score catalog.json withholds (null, "pending inventory") is not stated in the structured data either.
        if row.get("score") is not None:
            node["additionalProperty"].append(
                {"@type": "PropertyValue", "name": "OpenSCAP score", "value": round(c["scorecard"]["score"], 1),
                 "unitText": "percent"})
    if row.get("availability") == "available":
        node["offers"] = {"@type": "Offer", "url": row["marketplace_url"], "availability": "https://schema.org/InStock",
                          "price": APPLIED_HOURLY_USD, "priceCurrency": "USD",
                          "priceSpecification": {"@type": "UnitPriceSpecification", "price": APPLIED_HOURLY_USD,
                                                 "priceCurrency": "USD", "unitCode": "HUR", "unitText": "hour"},
                          "seller": ORG}
    return node


def head(title: str, desc: str, canonical: str, nodes: list[dict]) -> str:
    url = f"{SITE}/{canonical}"
    return f"""<!DOCTYPE html>
<!-- SPDX-FileCopyrightText: 2026 StigReady -->
<!-- SPDX-License-Identifier: LicenseRef-StigReady-Proprietary -->
<!-- Generated by scripts/build-evidence-pages.py from config/applied-evidence.json. Change the generator or its input, not this file. -->
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta http-equiv="Content-Security-Policy" content="{CSP}">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{e(title)}</title>
    <meta name="description" content="{e(desc)}">
    <meta name="author" content="StigReady">
    <meta name="robots" content="index,follow">
    <meta name="theme-color" content="#0C2340">
    <link rel="canonical" href="{url}">
    <link rel="icon" type="image/png" href="https://stigready.com/assets/logo.png">
    <link rel="apple-touch-icon" href="https://stigready.com/assets/logo.png">

    <!-- Open Graph, as on the home page -->
    <meta property="og:type" content="website">
    <meta property="og:site_name" content="StigReady">
    <meta property="og:locale" content="en_US">
    <meta property="og:url" content="{url}">
    <meta property="og:title" content="{e(title)}">
    <meta property="og:description" content="{e(desc)}">
    <meta property="og:image" content="{CARD}">
    <meta property="og:image:width" content="{CARD_W}">
    <meta property="og:image:height" content="{CARD_H}">
    <meta property="og:image:alt" content="StigReady: STIG and CIS Benchmark hardened AMIs for AWS">

    <!-- Twitter -->
    <meta name="twitter:card" content="summary_large_image">
    <meta name="twitter:site" content="@Stigready">
    <meta name="twitter:title" content="{e(title)}">
    <meta name="twitter:description" content="{e(desc)}">
    <meta name="twitter:image" content="{CARD}">

    <script type="application/ld+json">
{jsonld(nodes)}
    </script>
    <link rel="stylesheet" href="/assets/css/site.css">
    <!-- Google tag (gtag.js), initialized by /assets/analytics.js -->
    <script async src="https://www.googletagmanager.com/gtag/js?id=G-R2J9HMP1XX"></script>
    <script src="/assets/analytics.js" defer></script>
</head>
<body class="bg-gray-900 text-gray-100 min-h-screen flex flex-col">
    <nav class="site-header bg-navy border-b border-gray-800 px-6 py-4 sticky top-0 z-20">
        <div class="max-w-6xl mx-auto flex items-center justify-between">
            <a href="/" class="flex items-center space-x-3" aria-label="StigReady home">
                <img src="/assets/logo.png" alt="StigReady" class="h-10 w-auto" width="40" height="40"/>
                <span class="text-xl font-black tracking-wide"><span class="text-white">STIG</span><span class="gold">READY</span></span>
            </a>
            <div class="hidden md:flex items-center space-x-6 text-sm font-medium">
                <a href="/#base-tier" class="text-gray-300 hover:text-white transition">Base</a>
                <a href="/applied/" class="text-white">Applied</a>
                <a href="/applied/evidence/" class="text-gray-300 hover:text-white transition">Evidence</a>
                <a href="/blog/" class="text-gray-300 hover:text-white transition">Blog</a>
                <a href="mailto:contact@stigready.com" class="bg-yellow-600 hover:bg-yellow-500 text-white px-4 py-2 rounded-md font-semibold transition">Contact</a>
            </div>
            <details class="mobile-nav">
                <summary aria-label="Menu">
                    <svg class="mobile-nav-icon mobile-nav-open" viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true" focusable="false"><path d="M4 6h16M4 12h16M4 18h16"></path></svg>
                    <svg class="mobile-nav-icon mobile-nav-close" viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true" focusable="false"><path d="M6 6l12 12M18 6L6 18"></path></svg>
                    <span>Menu</span>
                </summary>
                <div class="mobile-nav-panel">
                    <ul>
                    <li><a href="/">Home</a></li>
                    <li><a href="/#base-tier">Base</a></li>
                    <li><a href="/applied/">Applied</a></li>
                    <li><a href="/applied/evidence/">Evidence</a></li>
                    <li><a href="/stigforge/">StigForge</a></li>
                    <li><a href="/#stigvalidated">StigValidated</a></li>
                    <li><a href="/blog/">Blog</a></li>
                    <li><a href="/blog/stigforge-galaxy-and-stigvalidated-release-dates.html">Release dates</a></li>
                    <li><a href="/#pricing">Pricing</a></li>
                    <li><a href="/disa-stig-hardened-aws-amis/">DISA STIG AMIs</a></li>
                    <li><a href="mailto:contact@stigready.com">Contact</a></li>
                    </ul>
                </div>
            </details>
            <script src="/assets/mobile-nav.js" defer></script>
        </div>
    </nav>
    <main class="flex-1">
    <div class="ev">
"""


def foot() -> str:
    return f"""    </div>
    </main>

    <footer class="bg-navy py-8 px-4 border-t border-gray-800">
        <p class="text-center text-xs text-gray-500 mb-3"><a href="/data-practices/" class="hover:text-white transition">Data practices</a></p>
        <p class="text-center text-xs text-gray-600">&copy; 2026 StigReady. All rights reserved.</p>
        <p class="text-center text-xs text-gray-600 mt-3 max-w-3xl mx-auto">
            {e(NON_AFFILIATION)} {e(TRADEMARKS)}
        </p>
    </footer>
</body>
</html>
"""



# Legacy evidence URLs removed in PR #133 (superseded versions -> current cell page; unlisted cells -> /applied/).
# GitHub Pages serves static files without HTTP 301 rules, so each path gets a CSP-clean meta-refresh + canonical stub
# (same pattern as stigapplied.html) and is excluded from sitemap.xml and evidence.json. If a cell later becomes live,
# the generated live evidence page takes precedence over its stub.
LEGACY_REDIRECTS: tuple[tuple[str, str], ...] = (
    ("alma-10-arm64-cis-l1/v1.0.2", "/applied/evidence/alma-10-arm64-cis-l1/"),
    ("alma-10-x86_64-cis-l1/v1.0.2", "/applied/evidence/alma-10-x86_64-cis-l1/"),
    ("alma-8-x86_64-cis-l1", "/applied/"),
    ("alma-8-x86_64-cis-l1/v1.0.2", "/applied/"),
    ("alma-8-x86_64-cis-l2", "/applied/"),
    ("alma-8-x86_64-cis-l2/v1.0.2", "/applied/"),
    ("alma-8-x86_64-stig", "/applied/"),
    ("alma-8-x86_64-stig/v1.0.2", "/applied/"),
    ("alma-9-x86_64-cis-l1", "/applied/"),
    ("alma-9-x86_64-cis-l1/v1.0.2", "/applied/"),
    ("alma-9-x86_64-cis-l2", "/applied/"),
    ("alma-9-x86_64-cis-l2/v1.0.2", "/applied/"),
    ("alma-9-x86_64-stig", "/applied/"),
    ("alma-9-x86_64-stig/v1.0.2", "/applied/"),
    ("rocky-10-arm64-cis-l1/v1.0.2", "/applied/evidence/rocky-10-arm64-cis-l1/"),
    ("rocky-10-arm64-cis-l2/v1.0.2", "/applied/evidence/rocky-10-arm64-cis-l2/"),
    ("rocky-10-x86_64-cis-l1/v1.0.2", "/applied/evidence/rocky-10-x86_64-cis-l1/"),
    ("rocky-10-x86_64-cis-l2/v1.0.2", "/applied/evidence/rocky-10-x86_64-cis-l2/"),
    ("rocky-10-x86_64-stig/v1.0.1", "/applied/evidence/rocky-10-x86_64-stig/"),
    ("ubuntu-24.04-arm64-cis-l1", "/applied/"),
    ("ubuntu-24.04-arm64-cis-l1/v1.0.2", "/applied/"),
    ("ubuntu-24.04-arm64-cis-l2", "/applied/"),
    ("ubuntu-24.04-arm64-cis-l2/v1.0.2", "/applied/"),
    ("ubuntu-24.04-x86_64-cis-l1", "/applied/"),
    ("ubuntu-24.04-x86_64-cis-l1/v1.0.1", "/applied/"),
    ("ubuntu-24.04-x86_64-cis-l2", "/applied/"),
    ("ubuntu-24.04-x86_64-cis-l2/v1.0.2", "/applied/"),
)


def redirect_page(target: str) -> bytes:
    label = "current build evidence" if target.startswith("/applied/evidence/") else "StigReady Applied"
    return (
        "<!DOCTYPE html>\n"
        "<!-- SPDX-FileCopyrightText: 2026 StigReady -->\n"
        "<!-- SPDX-License-Identifier: LicenseRef-StigReady-Proprietary -->\n"
        '<html lang="en">\n'
        "<head>\n"
        '    <meta charset="UTF-8">\n'
        f"    <meta http-equiv=\"Content-Security-Policy\" content=\"{CSP}\">\n"
        '    <meta name="viewport" content="width=device-width, initial-scale=1.0">\n'
        f"    <title>Moved to {e(label)} | StigReady</title>\n"
        '    <meta name="robots" content="noindex,follow">\n'
        f'    <link rel="canonical" href="{SITE}{e(target)}">\n'
        f'    <meta http-equiv="refresh" content="0; url={e(target)}">\n'
        "</head>\n"
        "<body>\n"
        f'    <p>This page has moved to <a href="{e(target)}">{e(label)}</a>.</p>\n'
        "    <p>&copy; 2026 StigReady. All rights reserved.</p>\n"
        "    <p>Not affiliated with or endorsed by DISA, DoD, NIST, CIS, Red Hat, Canonical, Amazon, the Rocky Enterprise Software Foundation, or the AlmaLinux OS Foundation. All trademarks are the property of their respective owners. Red Hat®, Red Hat Enterprise Linux® and Ansible® are trademarks of Red Hat, Inc. Ubuntu® is a trademark of Canonical Ltd. Amazon Web Services, AWS, AWS Marketplace, Graviton and Amazon Linux are trademarks of Amazon.com, Inc. or its affiliates. Rocky Linux is a trademark of the Rocky Enterprise Software Foundation. AlmaLinux is a trademark of the AlmaLinux OS Foundation. Linux is the registered trademark of Linus Torvalds in the U.S. and other countries. CIS® and CIS Benchmarks™ are trademarks of the Center for Internet Security, Inc. StigReady does not provide commercial licenses for Red Hat products.</p>\n"
        "</body>\n"
        "</html>\n"
    ).encode("utf-8")


def is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def os_counts(c: dict) -> dict | None:
    return ((c.get("cve") or {}).get("classes") or {}).get("os-pkgs")


def check_types(c: dict, where: str) -> bool:
    """Every number a page prints must be a number of the right kind."""
    bad = []
    sc = c.get("scorecard") or {}
    if not (isinstance(sc.get("score"), (int, float)) and not isinstance(sc.get("score"), bool) and 0 <= sc["score"] <= 100):
        bad.append("scorecard.score")
    bad += [f"scorecard.{k}" for k in ("pass", "fail", "notapplicable", "notchecked") if not is_int(sc.get(k))]
    for cls, acc in (((c.get("cve") or {}).get("classes")) or {}).items():
        bad += [f"cve.{cls}.{k}" for k in ("packages", "findings") if not is_int(acc.get(k))]
        for field in ("distinct", "distinct_fixable"):
            d = acc.get(field) or {}
            bad += [f"cve.{cls}.{field}.{s}" for s in SEVERITIES if not is_int(d.get(s))]
    if not is_int((c.get("sbom") or {}).get("components")):
        bad.append("sbom.components")
    if not is_int((c.get("signature") or {}).get("manifest_files")):
        bad.append("signature.manifest_files")
    for b in bad:
        problems.append(f"{where}: {b} is not a number of the expected type")
    return not bad


def matching_deferred(c: dict) -> bool:
    """The record's CVE matching did not run (CVE_MATCHING_DEFERRED): its OS and language counts are not assessments."""
    end = CVE_MATCHING_DEFERRED.get(c.get("os_key"))
    return bool(end) and str((c.get("cve") or {}).get("created_at", ""))[:10] < end


# "pending review" (stigready-web#129, co-owner decision 2026-12-10): config/applied-evidence.json may list, at the top
# level, entries {"cell", "evidence_version", "catalog_version", "reason"}. Such an entry says the cell keeps publishing
# its previous evidence (evidence_version) while catalog.json sells a newer version (catalog_version) whose evidence has
# not been reviewed. Only an entry that names exactly the record's version and exactly the catalog's version excuses the
# version mismatch; once the newer evidence is reviewed, the record is replaced and the entry removed. The deferred
# RHEL 10 CVE review check is not affected: a record whose own scan is unreviewed still fails.
PENDING_REVIEW: dict[str, dict] = {}
SCORE_PENDING = "pending inventory"


def pending_covers(c: dict, row: dict | None) -> bool:
    p = PENDING_REVIEW.get(c.get("cell"))
    return bool(p) and row is not None and str(p.get("evidence_version")) == str(c.get("version")) \
        and str(p.get("catalog_version")) == str(row.get("version"))


def score_text(c: dict, row: dict | None) -> str:
    """The score a page prints: the signed score, or "pending inventory" when catalog.json withholds it (null)."""
    if row is not None and row.get("score") is None:
        return SCORE_PENDING
    return f"{c['scorecard']['score']:.1f}%"


def product_desc(c: dict, row: dict | None) -> str:
    """The Product description: it names a published score only when catalog.json publishes one."""
    tail = ("with a published OpenSCAP score and build evidence." if row is None or row.get("score") is not None
            else "with build evidence (OpenSCAP score pending inventory).")
    return f"StigReady Applied image for AWS: {image_label(c)} on {c['arch']}, {tail}"


def check_pending_review(doc: dict, cells: list[dict], cat: dict) -> None:
    entries = doc.get("pending_review") or []
    if not isinstance(entries, list):
        problems.append("pending_review is not a list")
        return
    by_cell = {c.get("cell"): c for c in cells}
    for p in entries:
        if not isinstance(p, dict) or not {"cell", "evidence_version", "catalog_version", "reason"} <= set(p):
            problems.append("pending_review entry lacks cell, evidence_version, catalog_version or reason")
            continue
        cell = p["cell"]
        if cell in PENDING_REVIEW:
            problems.append(f"{cell}: listed twice in pending_review")
        PENDING_REVIEW[cell] = p
        c = by_cell.get(cell)
        if c is None or "os_key" not in c:
            problems.append(f"{cell}: pending_review names a cell with no evidence record")
            continue
        row = cat.get((c["os_key"], c["arch"], c["profile"]))
        if not pending_covers(c, row):
            problems.append(f"{cell}: pending_review says evidence v{p['evidence_version']} while catalog.json sells "
                            f"v{p['catalog_version']}, but the record is v{c.get('version')} and catalog.json sells "
                            f"v{(row or {}).get('version')}; review done? publish the reviewed record and drop the entry")


def pending_note(c: dict, row: dict | None) -> str:
    """On a product page, say that the catalog version's evidence is not published yet (pending_review)."""
    if not pending_covers(c, row):
        return ""
    return (f'        <p class="muted">The evidence summary for v{e(row["version"])} is pending review and is not '
            f'published yet. The summary below is for v{e(c["version"])}.</p>\n')


def check_record(c: dict, cat: dict) -> None:
    where = f"{c.get('cell')} v{c.get('version')}"
    for p in c.get("problems") or []:
        problems.append(f"{where}: extract problem: {p}")
    if c.get("problems"):
        return
    if not VERSION_RE.match(str(c.get("version"))):
        problems.append(f"{where}: version is not N.N.N")
        return
    if c.get("cell") != f"{c.get('os_key')}-{c.get('arch')}-{c.get('profile')}":
        problems.append(f"{where}: cell is not <os_key>-<arch>-<profile>")
        return
    if not check_types(c, where):
        return
    row = cat.get((c["os_key"], c["arch"], c["profile"]))
    if row is None or row.get("line") != "stigapplied" or row.get("availability") not in ("available", "coming-soon"):
        problems.append(f"{where}: not an available or coming-soon Applied row in catalog.json")
        return
    if row.get("availability") == "available" and not str(row.get("marketplace_url") or "").startswith(LISTING_PREFIX):
        problems.append(f"{where}: catalog.json marketplace_url is not under {LISTING_PREFIX}")
    if row.get("availability") == "coming-soon" and row.get("marketplace_url"):
        problems.append(f"{where}: a coming-soon row in catalog.json must not carry a Marketplace link")
    if row.get("version") != c["version"] and not pending_covers(c, row):
        problems.append(f"{where}: catalog.json sells v{row.get('version')}")
    # A null catalog score is the catalog withholding a score the README Image Inventory does not back
    # (stigready publish-catalog, marketplace-legal condition 4), not a different score. The page then shows
    # "pending inventory" in place of the score (score_text()).
    if row.get("score") is not None and row.get("score") != c["scorecard"]["score"]:
        problems.append(f"{where}: catalog.json score {row.get('score')} is not the signed score {c['scorecard']['score']}")
    sc = c["scorecard"]
    if sc["pass"] + sc["fail"] == 0 or round(100 * sc["pass"] / (sc["pass"] + sc["fail"]), 1) != sc["score"]:
        problems.append(f"{where}: score {sc['score']} is not pass/(pass+fail)")
    if c["fips"] != (c["profile"] == "stig"):
        problems.append(f"{where}: FIPS {c['fips']} on profile {c['profile']}")
    if c["profile"] == "stig" and c["os_key"] not in STIG_NAME:
        problems.append(f"{where}: no STIG name for {c['os_key']}")
    if not c.get("ami_matches_live_listing"):
        problems.append(f"{where}: the bundle was not matched to the live listing's AMI")
    if (c.get("signature") or {}).get("cosign_verified") is not True:
        problems.append(f"{where}: signature not verified at extraction")
    if len(c["exemptions"]) != sc["fail"] or c["gate"].get("nonexempt_failures") != 0:
        problems.append(f"{where}: {sc['fail']} failing rules but {len(c['exemptions'])} exemptions")
    for x in c["exemptions"]:
        if x["class"] not in CLASS_LABEL:
            problems.append(f"{where}: exemption class {x['class']!r} has no public label")
    end = CVE_MATCHING_DEFERRED.get(c["os_key"])
    if end and not matching_deferred(c):
        problems.append(f"{where}: a {c['os_key']} scan dated {str(c['cve'].get('created_at'))[:10]}, on or after "
                        f"{end}, when its CVE matching stopped being deferred; review what it assessed before publishing")
    osc = os_counts(c)
    if osc is None:
        problems.append(f"{where}: the CVE scan has no OS-package result")
    elif c["os_key"] not in OS_NOT_ASSESSED and osc["findings"] == 0 and c["os_key"] not in OS_ZERO_REVIEWED:
        # Fail closed: a zero here is more likely a scanner that cannot see the OS (as on EL 10) than a clean image.
        problems.append(f"{where}: zero OS-package findings on {c['os_key']}, which is neither OS_NOT_ASSESSED nor "
                        "OS_ZERO_REVIEWED; review whether Trivy can assess it")
    if (c["os_key"].split("-")[0] in ("rhel", "rocky", "alma") and int(c["os_key"].split("-")[1].split(".")[0]) >= 10
            and c["os_key"] not in OS_NOT_ASSESSED):
        problems.append(f"{where}: {c['os_key']} is an EL 10 release missing from OS_NOT_ASSESSED")
    if set((c["cve"]["classes"] or {})) - {"os-pkgs", "lang-pkgs"}:
        problems.append(f"{where}: a Trivy result class with no public wording: {sorted(c['cve']['classes'])}")
    filt = (c.get("cve") or {}).get("severity_filter")
    if not filt or not {x.lower() for x in filt} <= set(SEVERITIES):
        problems.append(f"{where}: the CVE scan's severity filter is not recorded")
    else:
        for cls, acc in c["cve"]["classes"].items():
            for sv in SEVERITIES:
                if sv not in {x.lower() for x in filt} and acc["distinct"][sv]:
                    problems.append(f"{where}: {cls} has {sv} findings outside the scan's severity filter {filt}")
    if not c.get("sbom"):
        problems.append(f"{where}: no SBOM")


def exemption_rows(c: dict) -> str:
    rows = []
    for x in c["exemptions"]:
        disa = ", ".join(x.get("disa") or []) or "no STIG ID in the build record"
        rows.append(
            f"<tr><td><code>{e(x['rule'])}</code><br><span class=\"muted\">{e(x['title'])}</span></td>"
            + (f"<td>{e(disa)}</td>" if c["profile"] == "stig" else "")
            + f"<td>{e(CLASS_LABEL[x['class']])}</td><td>{prose(x['why'])}</td><td>{prose(x['customer_action'])}</td></tr>")
    disa_h = "<th>STIG ID</th>" if c["profile"] == "stig" else ""
    return (f"<div class=\"tbl\"><table><thead><tr><th>Rule</th>{disa_h}<th>Category</th><th>Why it fails in the image"
            f"</th><th>What you do</th></tr></thead><tbody>\n" + "\n".join(rows) + "\n</tbody></table></div>")


SEV_TITLE = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "unknown": "Unrated"}


def scanned(c: dict) -> list[str]:
    """The severities the scan ran with, in table order (Trivy --severity, from the signed build log)."""
    f = {x.lower() for x in c["cve"]["severity_filter"]}
    return [s for s in SEVERITIES if s in f]


def count_table(acc: dict, sevs: list[str], found: str, fixed: str) -> str:
    head_ = "".join(f"<th>{SEV_TITLE[s]}</th>" for s in sevs)
    cells = "".join(f"<td>{e(acc['distinct'][s])}</td>" for s in sevs)
    fix = "".join(f"<td>{e(acc['distinct_fixable'][s])}</td>" for s in sevs)
    return (f"<div class=\"tbl\"><table><thead><tr><th></th>{head_}</tr></thead><tbody>\n<tr><td>{found}</td>{cells}"
            f"</tr>\n<tr><td>{fixed}</td>{fix}</tr>\n</tbody></table></div>\n")


def cve_section(c: dict) -> str:
    v = c["cve"]
    fam = c["os_key"].split("-")[0]
    osn = e(os_long(c["os_key"]))
    fixed_label = "Of those, Trivy reported a fixed package version at scan time"
    sevs = scanned(c)
    skipped = [SEV_TITLE[s] for s in SEVERITIES if s not in sevs]
    out = [f"<p>Scanned with Trivy {e(v['scanner_version'])} in the image build on {utc(v['created_at'])}, for "
           f"{e(', '.join(SEV_TITLE[s] for s in sevs))} severity only"
           + (f" ({e(' and '.join(skipped))} severity CVEs were not scanned for and are not counted)" if skipped else "")
           + ". Counts are distinct CVE identifiers at that date; CVEs published later are not counted. OS packages "
           "and language packages are counted separately.</p>\n<h3>OS packages</h3>\n"]
    osc = v["classes"]["os-pkgs"]
    if matching_deferred(c):
        return (f"<p>Trivy {e(v['scanner_version'])} ran in the image build on {utc(v['created_at'])}, but CVE matching was "
                f"not run on {osn}, so this page shows no CVE counts.</p>\n<h3>OS packages</h3>\n"
                f"<p>{e(OS_MATCHING_DEFERRED.format(osn=os_long(c['os_key'])))}</p>\n"
                f"<h3>Language packages</h3>\n<p>{e(LANG_NOT_ASSESSED)}</p>\n"
                "<p class=\"muted\">The scan's report is in the full evidence bundle, on request.</p>")
    if c["os_key"] in OS_NOT_ASSESSED:
        if osc["findings"] == 0:
            out.append(f"<p>Not assessed. Trivy matched no OS-package advisories in this scan; whether it can assess "
                       f"{osn} packages in this build's scan mode is not established, so the zero is not shown as a "
                       "count.</p>\n")
        else:
            out.append(f"<p>Not fully assessed. Trivy matched the OS-package advisories below in this scan, so these "
                       f"CVEs are present; whether it can assess all {osn} packages in this build's scan mode is not "
                       "established, so read the counts as a lower bound.</p>\n" + count_table(osc, sevs, "CVEs found (at least)", fixed_label))
    else:
        out.append(count_table(osc, sevs, "CVEs found", fixed_label))
        if fam in FIXED_ONLY_FAMILIES:
            out.append(f"<p class=\"muted\">Trivy's data for Rocky Linux and AlmaLinux lists only CVEs that have a "
                       "published fix, so these counts do not include unfixed CVEs and are not comparable with the Red "
                       "Hat Enterprise Linux pages.</p>\n")
    lang = v["classes"].get("lang-pkgs")
    if lang:
        out.append("<h3>Language packages (Go binaries)</h3>\n"
                   f"<p>Go modules and the Go standard library compiled into binaries in the image, such as the AWS "
                   f"Systems Manager agent: {e(lang['packages'])} detected.</p>\n"
                   + count_table(lang, sevs, "CVEs found", fixed_label))
    else:
        out.append(f"<h3>Language packages</h3>\n<p>{e(LANG_NOT_ASSESSED)}</p>\n")
    out.append("<p class=\"muted\">The per-CVE list is in the full evidence bundle, on request.</p>")
    return "".join(out)


def sbom_omits_agent(c: dict) -> bool:
    """The scan has a Go-binary (lang-pkgs) result but the SBOM lists no Go-binary package (stigready-web#99)."""
    return "lang-pkgs" in c["cve"]["classes"] and not c.get("_go_packages")


def sbom_note(c: dict) -> str:
    if not sbom_omits_agent(c):
        return ""
    return f'\n        <p class="muted">{e(SBOM_OMITS_AGENT_UNASSESSED if matching_deferred(c) else SBOM_OMITS_AGENT)}</p>'


def version_page(c: dict, row: dict, extracted: str) -> str:
    sc, x, name = c["scorecard"], c["xccdf"], product_name(c)
    prof = c["ssg_profile"]
    fam = c["os_key"].split("-")[0]
    ver = c["version"]
    # The title keeps "<image label> (<arch>)": the STIG-name controls look for it in <title> and <h1>.
    lab = f"{image_label(c)} ({c['arch']})"
    title = first_fit(MAX_TITLE, f"{lab} v{ver} evidence", f"{lab} v{ver}")
    st = score_text(c, row)
    desc = first_fit(MAX_DESC,
                     f"{name} v{ver}: OpenSCAP score {st}, rule counts, exemptions with reasons, CVE counts, SBOM and signed digests.",
                     f"{name} v{ver}: OpenSCAP score {st}, exemptions, CVE counts, SBOM and signed digests.",
                     f"{name} v{ver}: OpenSCAP score {st}, CVE counts, SBOM and signed digests.")
    pdesc = product_desc(c, row)
    body = [head(title, desc, page_rel(c), [
        breadcrumb(("StigReady Applied", "applied/"), ("Build evidence", "applied/evidence/"),
                   (lab, product_rel(c)), (f"v{ver}", page_rel(c))),
        product_node(c, row, page_rel(c), pdesc, True)])]
    body.append(f"""        <p class="text-xs text-yellow-500 font-semibold uppercase tracking-widest mb-3"><a href="/applied/evidence/">Applied evidence</a> / {e(c['cell'])}</p>
        <h1>{e(name)} <span class="gold">v{e(ver)}</span></h1>
        <p>Build evidence summary for version v{e(ver)} of this image, taken from that version's evidence bundle. The
        Signature section lists the signed files it was read from. A later version gets its own page.</p>
        <p>{listing_link(row)} ·
        <a href="/{product_rel(c)}">All versions of this image</a> · <a href="/applied/evidence/">All Applied images</a></p>
        <div class="tiles">
            <div class="tile"><div class="k">OpenSCAP score</div><div class="v">{e(st)}</div></div>
            <div class="tile"><div class="k">Rules passed</div><div class="v">{e(sc['pass'])}</div></div>
            <div class="tile"><div class="k">Rules failed</div><div class="v">{e(sc['fail'])}</div></div>
            <div class="tile"><div class="k">Not applicable</div><div class="v">{e(sc['notapplicable'])}</div></div>
            <div class="tile"><div class="k">Not checked</div><div class="v">{e(sc['notchecked'])}</div></div>
        </div>

        <h2>How it was scored</h2>
        <ul>
            <li>Scanned with OpenSCAP in the image build on {utc(x['start_time'])}.</li>
            <li>Content: SCAP Security Guide {e(x['ssg_version'])}, profile “{e(prof['title'])}”
                (<code>{e(prof['id'])}</code>){f", with the refined value{'s' if len(c['tailoring']) != 1 else ''} listed below" if prof['tailored'] else ", as published"}.</li>
            <li>Score = rules passed ÷ (rules passed + rules failed). Every rule listed under Exemptions failed in the
                scan and counts as a failure in the score. Not-applicable and not-checked rules are not scored.</li>
""")
    major = c["os_key"].split("-")[1]
    if c["profile"] == "stig" and fam in ("rocky", "alma"):
        body.append(f"""            <li>This image runs {e(OS_LONG[fam])} {e(major)}, not Red Hat Enterprise Linux. Red Hat does not
                provide, support or endorse it.</li>
""")
    if c["profile"] == "stig" and major == "10":
        body.append("""            <li>Scored with the SCAP Security Guide's RHEL 10 STIG profile.</li>
""")
    if fam in ("rocky", "alma"):
        body.append(f"""            <li>{e(OS_LONG[fam])} is scored with the SCAP Security Guide content for Red Hat Enterprise Linux, so
                the checks that only Red Hat Enterprise Linux can pass appear as exemptions below.</li>
""")
    if c["gate"].get("enforce") is True:
        body.append(f"""            <li>The build's OpenSCAP gate was enforced: floor {e(c['gate']['floor'])}%, and no failing rule without a
                documented exemption.</li>
""")
    if c["profile"] == "stig":
        body.append("""            <li>FIPS mode is enabled, using the OS vendor's FIPS cryptographic modules.</li>
""")
        if fam == "ubuntu":
            body.append("""            <li>No Ubuntu Pro subscription is included. Ongoing ESM and FIPS updates require your own Ubuntu Pro
                subscription.</li>
""")
    if fam == "ubuntu" and c["profile"] != "stig":
        body.append("""            <li>No Ubuntu Pro subscription is included. Security fixes published only through Ubuntu Pro (ESM)
                require your own Ubuntu Pro subscription.</li>
""")
    if fam == "rhel":
        body.append("""            <li>Red Hat Enterprise Linux images are BYOL: you supply your own Red Hat subscription. StigReady does
                not sell or provide Red Hat commercial licenses.</li>
""")
    body.append("""        </ul>
        <p class="muted">An OpenSCAP score measures this image against SSG content. It is not a certification,
        authorization or accreditation, and it is not an assessment of your system.</p>
""")

    n = len(c["exemptions"])
    src = ("the signed POA&amp;M lists the same rules" if c.get("poam_signed")
           else "this record is not covered by the bundle's signature")
    body.append(f"""
        <h2>Exemptions ({n})</h2>
        <p>Each rule below fails in the image for the reason given, and the last column is what you do to meet it
        on your instance. The reasons and actions come from the build record ({src}).</p>
        {exemption_rows(c) if n else '<p>None.</p>'}
""")
    if c["tailoring"]:
        body.append("""
        <h2>Refined values</h2>
        <p>The scan used the SSG profile with these values changed. The change is in the bundle's signed tailoring
        file.</p>
""")
        for t in c["tailoring"]:
            base, used = accounts(t.get("ssg_default")), accounts(t.get("value"))
            if base is not None and used is not None and set(base) <= set(used):
                added = [a for a in used if a not in base]
                what = (f"The SSG default list of local accounts, plus the accounts this image itself has: "
                        f"{', '.join(f'<code>{e(a)}</code>' for a in added)}.")
            else:
                what = f"SSG default: <code>{e(t.get('ssg_default'))}</code>."
            body.append(f"""        <p><code>{e(t['variable'])}</code>: {what}</p>
        <p class="muted">Value used: <code>{e(t['value'])}</code></p>
""")
    body.append(f"""
        <h2>CVE scan</h2>
        {cve_section(c)}

        <h2>SBOM</h2>
        <p>{e(c['sbom']['format'])}, {e(c['sbom']['components'])} components:
        <a href="sbom.cdx.json.gz">sbom.cdx.json.gz</a> (gzip). Uncompressed, its SHA-256 is the one in the signed
        manifest: <code>{e(c['sbom']['sha256'].removeprefix('sha256:'))}</code>.</p>{sbom_note(c)}

        <h2>Signature</h2>
        <p>The bundle's manifest lists a SHA-256 digest for each of its {e(c['signature']['manifest_files'])} files and was
        signed with cosign on {utc(c['signature']['signed_at'])}. When this summary was extracted on
        {e(extracted[:10])}, the signature verified and each file this page summarises matched its digest:</p>
        <div class="tbl"><table><thead><tr><th>File in the bundle</th><th>SHA-256</th></tr></thead><tbody>
""")
    for rel, dg in sorted(c["signed_digests"].items()):
        body.append(f"""        <tr><td><code>{e(rel)}</code></td><td><code>{e((dg or '').removeprefix('sha256:'))}</code></td></tr>
""")
    body.append("""        </tbody></table></div>

        <h2>The full bundle</h2>
        <p>The OpenSCAP ARF and HTML reports, the per-CVE list, the build logs and the rest of the bundle are
        available from <a href="mailto:support@stigready.com">support@stigready.com</a> on request.</p>
""")
    body.append(foot())
    return "".join(body)


def listing_link(row: dict) -> str:
    if row.get("availability") == "available":
        return f'<a href="{e(row["marketplace_url"])}" rel="noopener noreferrer">AWS Marketplace listing</a>'
    return "AWS Marketplace listing: Coming soon"


def listing_sentence(row: dict, meta: dict) -> str:
    if row.get("availability") == "available":
        return (f'The version its\n        <a href="{e(row["marketplace_url"])}" rel="noopener noreferrer">AWS Marketplace listing</a> offered on\n'
                f'        {e(meta["extracted_at"][:10])} was v{e(row["version"])}.')
    return "This image is Coming soon on AWS Marketplace and cannot be bought yet; there is no listing to link."


PARENT_BUYER_PAGE = {
    ("rhel-9", "stig"): ("/amis/rhel-9-disa-stig/", "RHEL 9 DISA STIG AWS AMIs"),
    ("ubuntu-24.04", "stig"): ("/amis/ubuntu-24-04-disa-stig/", "Ubuntu 24.04 DISA STIG AWS AMIs"),
    ("rocky-9", "cis-l1"): ("/amis/rocky-linux-9-cis/", "Rocky Linux 9 CIS Benchmark AWS AMIs"),
    ("rocky-9", "cis-l2"): ("/amis/rocky-linux-9-cis/", "Rocky Linux 9 CIS Benchmark AWS AMIs"),
    ("rhel-9", "cis-l1"): ("/amis/rhel-9-cis/", "RHEL 9 CIS Benchmark AWS AMIs"),
    ("rhel-9", "cis-l2"): ("/amis/rhel-9-cis/", "RHEL 9 CIS Benchmark AWS AMIs"),
}


def product_page(versions: list[dict], row: dict, meta: dict, by_key: dict[tuple[str, str, str], dict]) -> str:
    sorted_versions = sorted(versions, key=lambda v: [int(x) for x in v["version"].split(".")], reverse=True)
    c = sorted_versions[0]
    name = product_name(c)
    lab = f"{image_label(c)} ({c['arch']})"
    pdesc = product_desc(c, row)
    st = score_text(c, row)
    prof_text = profile_label(c).removeprefix("with ")
    other_arch = "arm64" if c["arch"] == "x86_64" else "x86_64"
    sibling = by_key.get((c["os_key"], other_arch, c["profile"]))
    parent = PARENT_BUYER_PAGE.get((c["os_key"], c["profile"]))
    if row.get("score") is not None:
        score_clause = f"published OpenSCAP score {e(st)} on v{e(c['version'])}"
    else:
        score_clause = f"version v{e(c['version'])} ({e(st)})"
    related_items = [
        f'            <li>{listing_link(row)} — launch or subscribe on AWS Marketplace ($0.08/hr or $532/yr per instance on top of EC2).</li>',
    ]
    if parent is not None:
        related_items.append(
            f'            <li><a href="{e(parent[0])}">{e(parent[1])}</a> — buyer guide covering x86_64 and arm64 pricing, OpenSCAP scores, and FAQ.</li>'
        )
    if c["profile"] == "stig":
        related_items.append(
            '            <li><a href="/disa-stig-hardened-aws-amis/">DISA STIG hardened AWS AMIs</a> — STIG coverage by OS, Base vs Applied comparison, evidence bundle contents, and FAQ.</li>'
        )
    related_items.append(
        '            <li><a href="/applied/">StigReady Applied catalog</a> — all CIS Benchmark Level 1/2 and STIG hardened AMIs with per-image evidence links.</li>'
    )
    if sibling is not None:
        sib_name = product_name(sibling)
        related_items.append(
            f'            <li><a href="/{product_rel(sibling)}">{e(sib_name)}</a> — sibling {e(other_arch)} architecture build evidence for {e(c["os"])} ({e(prof_text)}).</li>'
        )
    related_items.extend([
        '            <li><a href="/applied/evidence/">All Applied build evidence</a> — full index and machine-readable <a href="/applied/evidence/evidence.json">evidence.json</a>.</li>',
        '            <li><a href="/stigforge/">StigForge Ansible roles</a> — public CIS and STIG Ansible roles behind StigReady Applied remediation.</li>',
    ])
    out = [head(first_fit(MAX_TITLE, f"{lab} evidence", lab),
                f"OpenSCAP score and build evidence summaries for each version of {name}.", product_rel(c), [
        breadcrumb(("StigReady Applied", "applied/"), ("Build evidence", "applied/evidence/"), (lab, product_rel(c))),
        product_node(c, row, product_rel(c), pdesc, False)])]
    out.append(f"""        <p class="text-xs text-yellow-500 font-semibold uppercase tracking-widest mb-3"><a href="/applied/evidence/">Applied evidence</a> / {e(c['cell'])}</p>
        <h1>{e(name)}</h1>
        <p>{e(name)} is a StigReady Applied hardened Amazon Machine Image for {e(c['os'])} ({e(c['arch'])}) built to {e(prof_text)}, with {score_clause}. Software fee: $0.08/hr or $532/yr per instance on top of EC2. Monthly releases, deprecating prior versions as new versions are updated and released.</p>
        <p>{listing_link(row)} · <a href="/{page_rel(c)}">Latest v{e(c['version'])} evidence summary</a> · <a href="/applied/">StigReady Applied</a></p>
        <div class="tiles">
            <div class="tile"><div class="k">Latest version</div><div class="v">v{e(c['version'])}</div></div>
            <div class="tile"><div class="k">OpenSCAP score</div><div class="v">{e(st)}</div></div>
            <div class="tile"><div class="k">Architecture</div><div class="v">{e(c['arch'])}</div></div>
            <div class="tile"><div class="k">Software fee</div><div class="v">$0.08/hr · $532/yr</div></div>
        </div>

        <h2>Overview</h2>
        <p>This page indexes the signed build evidence summaries for {e(name)}, one page per released version. {listing_sentence(row, meta)} Each version summary records the in-build OpenSCAP score and rule counts, every exemption with its reason and post-launch action, CVE scan counts, the CycloneDX SBOM, and the SHA-256 digests from the bundle's signed manifest.</p>
{pending_note(c, row)}
        <h2>Published versions and evidence</h2>
        <div class="tbl"><table><thead><tr><th>Version</th><th>OpenSCAP score</th><th>Scanned</th><th>Evidence</th></tr></thead><tbody>
""")
    for v in sorted_versions:
        out.append(f"""        <tr><td>v{e(v['version'])}</td><td>{e(score_text(v, row))}</td><td>{utc(v['xccdf']['start_time'])}</td><td><a href="/{page_rel(v)}">Summary</a></td></tr>
""")
    out.append("""        </tbody></table></div>
        <p class="muted mt-4">Full evidence bundles (OpenSCAP ARF and HTML reports, POA&amp;M, per-CVE list, and build logs) are available from <a href="mailto:support@stigready.com">support@stigready.com</a> on request.</p>

        <h2>Related links</h2>
        <ul>
""" + "\n".join(related_items) + f"""
        </ul>

        <h2>Compliance notice</h2>
        <p class="muted">{NON_AFFILIATION} Scores measure each image against SCAP Security Guide content with OpenSCAP. They are not a certification, authorization or accreditation.</p>
""")
    out.append(foot())
    return "".join(out)


def index_page(cells: list[dict], cat: dict, meta: dict) -> str:
    title = "StigReady Applied build evidence summaries"
    desc = ("Per-version evidence for every StigReady Applied image: OpenSCAP scores, exemptions with reasons, CVE "
            "counts, SBOM and signed digests.")
    out = [head(title, desc, "applied/evidence/", [
        breadcrumb(("StigReady Applied", "applied/"), ("Build evidence", "applied/evidence/"))])]
    out.append(f"""        <p class="text-xs text-yellow-500 font-semibold uppercase tracking-widest mb-3">StigReady Applied</p>
        <h1>Build evidence, <span class="gold">per version</span></h1>
        <p>Each StigReady Applied image version has a summary of its signed build evidence: the OpenSCAP score and rule
        counts, every exemption with its reason and what you do about it, the CVE counts by severity, the SBOM, and the
        digests from the bundle's signed manifest. The full bundle (ARF and HTML reports, per-CVE list, build logs) is
        available from <a href="mailto:support@stigready.com">support@stigready.com</a> on request.</p>
        <p class="muted">The versions below are the ones the AWS Marketplace listings offered on
        {e(meta['extracted_at'][:10])}. Each page describes one version only.</p>
        <p class="muted">Machine-readable summary of this table: <a href="evidence.json">evidence.json</a>.</p>
        <p class="muted">How the evidence is kept: the write-once evidence store verifies each bundle&rsquo;s cosign
        signature and SHA-256 digests before accepting it, replicates it off-site to S3 with 10-year Object Lock, and
        re-verifies every stored bundle daily. Promotion also requires a signed post-build review.</p>
        <div class="tbl"><table><thead><tr><th>Image</th><th>Architecture</th><th>Profile</th><th>Version</th>
        <th>OpenSCAP score</th><th>Scanned</th><th>Evidence</th></tr></thead><tbody>
""")
    for c in sorted(cells, key=lambda c: (c["os_key"], c["profile"], c["arch"])):
        out.append(f"""        <tr><td>{e(c['os'])}</td><td>{e(c['arch'])}</td><td>{e(profile_label(c).removeprefix('with '))}</td><td>v{e(c['version'])}</td><td>{e(score_text(c, cat.get((c['os_key'], c['arch'], c['profile']))))}</td><td>{utc(c['xccdf']['start_time'])[:10]}</td><td><a href="/{page_rel(c)}">Summary</a> · <a href="/{product_rel(c)}">All versions</a></td></tr>
""")
    out.append("""        </tbody></table></div>
        <p class="muted mt-4">Scores measure each image against SCAP Security Guide content with OpenSCAP. They are not a
        certification, authorization or accreditation.</p>
""")
    out.append(foot())
    return "".join(out)


EVIDENCE_JSON_SCHEMA = 1
EVIDENCE_JSON_DISCLAIMER = (NON_AFFILIATION + " Scores measure each image against SCAP Security Guide content with "
                           "OpenSCAP. They are not a certification, authorization or accreditation.")


def plain(s) -> str:
    """Record text as the page reads it: the code spans prose() turns into <code> lose their backticks."""
    return re.sub(r"`([^`<>]+)`", r"\1", "" if s is None else str(s))


def utc_date(ts: str | None) -> str | None:
    """The YYYY-MM-DD the page prints for a scan time (utc())."""
    return utc(ts)[:10] if ts else None


def cve_os_pkgs(c: dict) -> tuple[dict | None, str, str | None]:
    """The OS-package CVE counts as the page's CVE scan section shows them: (counts or None, status, note).
    Where the page shows no count, the counts are None; where it shows them as a lower bound, so does the status."""
    osc = c["cve"]["classes"]["os-pkgs"]
    osn = os_long(c["os_key"])
    if matching_deferred(c):
        return None, "not-assessed", OS_MATCHING_DEFERRED.format(osn=osn)
    if c["os_key"] in OS_NOT_ASSESSED:
        if osc["findings"] == 0:
            return None, "not-assessed", (f"Not assessed. Trivy matched no OS-package advisories in this scan; whether it "
                                         f"can assess {osn} packages in this build's scan mode is not established, so the "
                                         "zero is not shown as a count.")
        note = (f"Not fully assessed. Trivy matched the OS-package advisories below in this scan, so these CVEs are "
                f"present; whether it can assess all {osn} packages in this build's scan mode is not established, so read "
                "the counts as a lower bound.")
        status = "lower-bound"
    else:
        note, status = None, "reported"
        if c["os_key"].split("-")[0] in FIXED_ONLY_FAMILIES:
            note = ("Trivy's data for Rocky Linux and AlmaLinux lists only CVEs that have a published fix, so these counts "
                    "do not include unfixed CVEs and are not comparable with the Red Hat Enterprise Linux pages.")
    d = osc["distinct"]
    return {"critical": d["critical"], "high": d["high"], "medium": d["medium"]}, status, note


def evidence_json_cell(c: dict, row: dict) -> dict:
    """One evidence.json entry, field by field, with the withholding rules of the cell's pages."""
    sc = c["scorecard"]
    withheld = row.get("score") is None
    pending = pending_covers(c, row)
    os_pkgs, os_status, os_note = cve_os_pkgs(c)
    return {
        "id": f"stigapplied-{c['cell']}",
        "cell": c["cell"],
        "evidence_url": f"{SITE}/{product_rel(c)}",
        "evidence_version": c["version"],
        "version_url": f"{SITE}/{page_rel(c)}",
        "catalog_version": row.get("version"),
        "review_status": "pending-review" if pending else "reviewed",
        "review_note": (f"The evidence summary for v{row['version']} is pending review and is not published yet. "
                        f"The summary below is for v{c['version']}.") if pending else None,
        "openscap": {
            "score": None if withheld else row.get("score"),
            "score_status": "pending-inventory" if withheld else "reported",
            "score_text": score_text(c, row),
            "pass": sc["pass"],
            "fail": sc["fail"],
            "not_applicable": sc["notapplicable"],
            "not_checked": sc["notchecked"],
            "ssg_version": c["xccdf"]["ssg_version"],
            "profile": c["ssg_profile"]["id"],
            "profile_title": c["ssg_profile"]["title"],
            "scanned_at": utc_date(c["xccdf"]["start_time"]),
        },
        "exemptions": [{
            "rule": x["rule"],
            "title": x["title"],
            # The STIG ID column is on STIG pages only; a CIS page shows no STIG ID.
            "stig_id": ((", ".join(x.get("disa") or []) or None) if c["profile"] == "stig" else None),
            "reason_class": CLASS_LABEL[x["class"]],
            "customer_action": plain(x["customer_action"]),
        } for x in c["exemptions"]],
        "cve": {
            "scanner": f"{c['cve']['scanner']} {c['cve']['scanner_version']}",
            "scanned_at": utc_date(c["cve"].get("created_at")),
            "os_pkgs": os_pkgs,
            "os_pkgs_status": os_status,
            "os_pkgs_note": os_note,
        },
        "sbom_url": f"{SITE}/{page_rel(c)}sbom.cdx.json.gz",
        "signed_digests": [{"name": rel_, "sha256": (dg or "").removeprefix("sha256:")}
                           for rel_, dg in sorted(c["signed_digests"].items())],
    }


def evidence_json(cells: list[dict], cat: dict, meta: dict) -> bytes:
    """applied/evidence/evidence.json: one entry per cell that has a page, sorted by cell."""
    by_cell: dict[str, list[dict]] = {}
    for c in cells:
        by_cell.setdefault(c["cell"], []).append(c)
    out = []
    for cell in sorted(by_cell):
        versions = by_cell[cell]
        c = versions[-1]  # the version the product page describes (product_page)
        row = cat[(c["os_key"], c["arch"], c["profile"])]
        if row.get("availability") != "available":
            continue
        out.append(evidence_json_cell(c, row))
    doc = {
        "schema": EVIDENCE_JSON_SCHEMA,
        "generated": meta["extracted_at"][:10],
        "source": f"{SITE}/applied/evidence/",
        "disclaimer": EVIDENCE_JSON_DISCLAIMER,
        "cells": out,
    }
    return (json.dumps(doc, ensure_ascii=False, indent=2) + "\n").encode()


def rel(p: Path) -> str:
    try:
        return str(p.relative_to(ROOT))
    except ValueError:
        return str(p)


def gz(data: bytes) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, compresslevel=9, mtime=0) as f:
        f.write(data)
    return buf.getvalue()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="compare, write nothing")
    ap.add_argument("--input", type=Path, default=INPUT)
    ap.add_argument("--catalog", type=Path, default=ROOT / "catalog.json")
    ap.add_argument("--out", type=Path, default=OUT)
    ap.add_argument("--sitemap", type=Path, default=ROOT / "sitemap.xml")
    ap.add_argument("--sbom-dir", type=Path, help="the extract's sbom/ directory: write each SBOM download from it")
    a = ap.parse_args(argv)

    doc = json.loads(a.input.read_text(encoding="utf-8"))
    cat = {(p["os_key"], p["arch"], p["profile"]): p
           for p in json.loads(a.catalog.read_text(encoding="utf-8"))["products"] if p.get("line") == "stigapplied"}
    if f"${APPLIED_HOURLY_USD}/hr" not in (ROOT / "index.html").read_text(encoding="utf-8"):
        problems.append(f"index.html no longer states ${APPLIED_HOURLY_USD}/hr for Applied: update APPLIED_HOURLY_USD")
    if not (doc.get("live_listings_checked") and doc.get("signatures_checked")):
        problems.append("the extract was made without the live-listing or signature check")
    cells = doc.get("cells") or []
    PENDING_REVIEW.clear()
    check_pending_review(doc, cells, cat)
    for c in cells:
        check_record(c, cat)
    for c in cells if not problems else []:
        src = (a.sbom_dir / f"{c['cell']}-v{c['version']}.cdx.json") if a.sbom_dir else \
            (a.out / c["cell"] / f"v{c['version']}" / "sbom.cdx.json.gz")
        try:
            raw = src.read_bytes()
            sbom = json.loads(gzip.decompress(raw) if src.suffix == ".gz" else raw)
        except (OSError, ValueError) as ex:
            problems.append(f"{c['cell']} v{c['version']}: cannot read the SBOM to check for Go binaries: {ex}")
            continue
        names = {str(x.get("name")) for x in sbom.get("components") or []}
        c["_go_packages"] = sorted(names & set(GO_BINARY_PACKAGES))
        lang = c["cve"]["classes"].get("lang-pkgs")
        if c["_go_packages"] and lang is not None and lang["packages"] == 0:
            problems.append(f"{c['cell']} v{c['version']}: the SBOM lists {', '.join(c['_go_packages'])} but the "
                            "lang-pkgs result detected no packages")
    have = {(c["os_key"], c["arch"], c["profile"]) for c in cells if "os_key" in c}
    for k, p in cat.items():
        if p.get("availability") == "available" and k not in have:
            problems.append(f"{':'.join(k)}: available in catalog.json but has no evidence record")

    pages: dict[Path, bytes] = {}
    if not problems:
        pages[a.out / "index.html"] = index_page(cells, cat, doc).encode()
        pages[a.out / "evidence.json"] = evidence_json(cells, cat, doc)
        by_product: dict[str, list[dict]] = {}
        by_key: dict[tuple[str, str, str], dict] = {}
        for c in cells:
            by_product.setdefault(c["cell"], []).append(c)
            by_key[(c["os_key"], c["arch"], c["profile"])] = c
        for cell, versions in by_product.items():
            k = (versions[0]["os_key"], versions[0]["arch"], versions[0]["profile"])
            pages[a.out / cell / "index.html"] = product_page(versions, cat[k], doc, by_key).encode()
        for c in cells:
            d = a.out / c["cell"] / f"v{c['version']}"
            pages[d / "index.html"] = version_page(c, cat[(c["os_key"], c["arch"], c["profile"])], doc["extracted_at"]).encode()
            if (c.get("_go_packages") and "lang-pkgs" not in c["cve"]["classes"] and c["cell"] not in LANG_ABSENT_REVIEWED
                    and e(LANG_NOT_ASSESSED).encode() not in pages[d / "index.html"]):
                problems.append(f"{c['cell']} v{c['version']}: the SBOM lists {', '.join(c['_go_packages'])}, the scan "
                                "has no lang-pkgs result, and the page does not say language packages were not assessed")
            if matching_deferred(c) and b"<h3>Language packages (Go binaries)</h3>" in pages[d / "index.html"]:
                problems.append(f"{c['cell']} v{c['version']}: CVE matching was deferred but the page shows Go-binary counts")
            if sbom_omits_agent(c) and e(SBOM_OMITS_AGENT_UNASSESSED if matching_deferred(c) else SBOM_OMITS_AGENT).encode() \
                    not in pages[d / "index.html"]:
                problems.append(f"{c['cell']} v{c['version']}: the scan has a Go-binary result, the SBOM lists none of "
                                f"{', '.join(GO_BINARY_PACKAGES)}, and the page does not say so")
            if c["profile"] != "stig" and b"FIPS" in pages[d / "index.html"]:
                problems.append(f"{c['cell']} v{c['version']}: a non-STIG page mentions FIPS")
        seen_titles: dict[str, Path] = {}
        for p, body in pages.items():
            if p.name != "index.html":
                continue
            text = body.decode()
            t = re.search(r"<title>(.*?)</title>", text, re.S)
            d = re.search(r'<meta name="description" content="([^"]*)"', text)
            t, d = html.unescape(t.group(1)) if t else "", html.unescape(d.group(1)) if d else ""
            if not t or len(t) > MAX_TITLE:
                problems.append(f"{rel(p)}: title is {len(t)} characters, the limit is {MAX_TITLE}: {t!r}")
            if not d or len(d) > MAX_DESC:
                problems.append(f"{rel(p)}: description is {len(d)} characters, the limit is {MAX_DESC}")
            if t in seen_titles:
                problems.append(f"{rel(p)}: same title as {rel(seen_titles[t])}: {t!r}")
            seen_titles[t] = p
            for need in ('property="og:title"', 'name="twitter:title"', 'type="application/ld+json"', '"BreadcrumbList"',
                         f'property="og:image" content="{CARD}"', f'property="og:image:width" content="{CARD_W}"',
                         f'property="og:image:height" content="{CARD_H}"', 'content="summary_large_image"'):
                if need not in text:
                    problems.append(f"{rel(p)}: missing {need}")
            ld = re.search(r'<script type="application/ld\+json">(.*?)</scr' + 'ipt>', text, re.S)
            for node in (json.loads(ld.group(1)).get("@graph", []) if ld else []):
                if node.get("@type") == "Product" and node.get("image") != CARD:
                    problems.append(f"{rel(p)}: Product has no image")
                offer = node.get("offers") if node.get("@type") == "Product" else None
                if offer and not (offer.get("price") and offer.get("priceCurrency") == "USD"):
                    problems.append(f"{rel(p)}: Offer has no price and priceCurrency")
        for p, body in pages.items():
            for n, line in enumerate(body.decode().splitlines(), 1):
                m = INTERNAL.search(line)
                if m:
                    problems.append(f"{rel(p)}:{n}: published text names {m.group(0)!r}")
    # Every SBOM download must be the signed SBOM: gunzip, then SHA-256 equals the manifest digest.
    for c in cells if not problems else []:
        d = a.out / c["cell"] / f"v{c['version']}"
        target = d / "sbom.cdx.json.gz"
        if a.sbom_dir:
            raw = (a.sbom_dir / f"{c['cell']}-v{c['version']}.cdx.json").read_bytes()
            pages[target] = gz(raw)
        if target in pages:
            raw = gzip.decompress(pages[target])
        elif target.is_file():
            raw = gzip.decompress(target.read_bytes())
        else:
            problems.append(f"{rel(target)}: missing")
            continue
        if "sha256:" + hashlib.sha256(raw).hexdigest() != c["sbom"]["sha256"]:
            problems.append(f"{rel(target)}: not the signed SBOM")

    if problems:
        print(f"build-evidence-pages: {len(problems)} problem(s), nothing written", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        return 1

    redirects: dict[Path, bytes] = {}
    for sub, target in LEGACY_REDIRECTS:
        rp = a.out / sub / "index.html"
        if rp not in pages:
            redirects[rp] = redirect_page(target)
    live_html = {p for p in pages if p.name == "index.html"}
    expected = set(live_html) | set(redirects)
    expected |= {a.out / c["cell"] / f"v{c['version']}" / "sbom.cdx.json.gz" for c in cells}
    expected.add(a.out / "evidence.json")
    existing = ({p for p in a.out.rglob("index.html")} | {p for p in a.out.rglob("*.gz")}) if a.out.is_dir() else set()
    if (a.out / "evidence.json").is_file():
        existing.add(a.out / "evidence.json")
    # Every live page is in sitemap.xml with the extraction date, and the sitemap names no evidence page that is gone.
    # Legacy redirect stubs stay out of sitemap.xml.
    sitemap = a.sitemap.read_text(encoding="utf-8") if a.sitemap.is_file() else ""
    want = {f"{SITE}/{p.parent.relative_to(a.out.parent.parent).as_posix()}/" for p in live_html}
    listed = set(re.findall(r"<loc>(https://stigready\.com/applied/evidence/[^<]*)</loc>", sitemap))
    all_files = {**pages, **redirects}
    if a.check:
        bad = [rel(p) for p in sorted(expected) if p in all_files and (not p.is_file() or p.read_bytes() != all_files[p])]
        bad += [f"{rel(p)} (stale: no record)" for p in sorted(existing - expected)]
        bad += [f"sitemap.xml: missing {u}" for u in sorted(want - listed)]
        bad += [f"sitemap.xml: lists {u}, which has no page" for u in sorted(listed - want)]
        if bad:
            print("build-evidence-pages --check: pages differ from config/applied-evidence.json:", file=sys.stderr)
            for b in bad:
                print(f"  - {b}", file=sys.stderr)
            return 1
        print(f"build-evidence-pages --check: OK, {len(expected)} files match their input")
        return 0
    for p in sorted(existing - expected):
        p.unlink()
    # sitemap.xml: drop every evidence <url>, then list the current pages, dated by the extraction.
    blocks = re.sub(r"\n  <url>\n    <loc>https://stigready\.com/applied/evidence/[^<]*</loc>.*?</url>", "", sitemap, flags=re.S)
    day = doc["extracted_at"][:10]
    add = "".join(f"\n  <url>\n    <loc>{u}</loc>\n    <lastmod>{day}</lastmod>\n    <changefreq>monthly</changefreq>\n"
                  f"    <priority>{'0.8' if u.endswith('/applied/evidence/') else '0.6'}</priority>\n  </url>"
                  for u in sorted(want))
    a.sitemap.write_text(blocks.replace("\n</urlset>", add + "\n</urlset>", 1), encoding="utf-8")
    for p, body in all_files.items():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(body)
    print(f"build-evidence-pages: wrote {len(all_files)} files under {rel(a.out)} ({len(redirects)} redirect stubs)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
