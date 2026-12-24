// SPDX-FileCopyrightText: 2026 StigReady
// SPDX-License-Identifier: LicenseRef-StigReady-Proprietary
// The only data this server reads, and the fixed text every response carries.

export const SITE = "https://stigready.com";
export const CATALOG_URL = SITE + "/catalog.json";
export const EVIDENCE_JSON_URL = SITE + "/applied/evidence/evidence.json";
export const EVIDENCE_INDEX_URL = SITE + "/applied/evidence/";
export const MARKETPLACE_PREFIX = "https://aws.amazon.com/marketplace/pp/";

export const DISCLAIMER =
  "Informational only. StigReady is not affiliated with or endorsed by DISA, DoD, NIST or CIS, and does not claim " +
  "certified, authorized or accredited status. OpenSCAP scores are build-time measurements, not a certification or an " +
  "authorization. The AWS Marketplace listing page is the live authority for availability, version and price.";

// The site's own wording (scripts/build-evidence-pages.py SCORE_PENDING): a score catalog.json withholds (null).
export const SCORE_PENDING_TEXT = "pending inventory";

// Static tier text, as stigready.com/llms-full.txt states it.
export const PRICING = {
  base: "StigReady Base: $0.02/hr or $149/yr per instance. AWS Marketplace software fee on top of normal EC2 costs; the " +
    "same rate for every instance type. Annual pricing is on each listing.",
  applied: "StigReady Applied: $0.08/hr or $532/yr per instance. AWS Marketplace software fee on top of normal EC2 " +
    "costs; the same rate for every instance type. Annual pricing is on each listing.",
};

export const TIER_NOTES = {
  base: "Base ships the STIG disk layout, SSH hardening, IMDSv2 enforced, SSM Agent and cloud-init key-pair injection. " +
    "It is not remediated to a CIS or STIG profile and has no OpenSCAP score; bring your own profile (for example the " +
    "public StigForge roles) or choose Applied.",
  applied: "Applied adds CIS Level 1, CIS Level 2 or STIG remediation of the rules each profile can automate, with a " +
    "public evidence page (OpenSCAP score, exemptions with reasons, CVE counts, SBOM and signed digests).",
};

export const CONTACT_NOTE = "Private Offers, volume pricing and BYOL RHEL: contact@stigready.com.";

export const SEARCH_DEFAULT_LIMIT = 20;
export const SEARCH_MAX_LIMIT = 50;
