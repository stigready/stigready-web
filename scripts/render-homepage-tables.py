#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 StigReady
# SPDX-License-Identifier: LicenseRef-StigReady-Proprietary
"""Write the home page's catalog tables into index.html, so the raw HTML carries them (crawlers, AI engines, no-JS).

index.html's own script still fetches catalog.json and stigforge-factory.json and replaces each table's rows
(filters, live data), so this only fills what the page shows before, or without, its script. The rows are the same
markup renderBase(), renderApplied(), renderFactoryMatrix() and renderRoleList() write with no filter set, from the
same files: one availability story, read from catalog.json only. No inline <script> is touched, so the page's CSP
hashes do not change.

    python3 scripts/render-homepage-tables.py           # rewrite the four blocks in index.html
    python3 scripts/render-homepage-tables.py --check   # exit 1 if index.html differs from what the inputs produce

Re-run it whenever catalog.json or stigforge-factory.json changes. CINC control web-home-tables-match-input fails
when index.html is stale.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PP_PREFIX = "https://aws.amazon.com/marketplace/pp/"
IND = " " * 28  # the <tbody> rows' indent in index.html
LI_IND = " " * 20


def esc(v) -> str:
    """index.html's esc(): the same five characters, the same entities."""
    s = "" if v is None else js_str(v)
    return "".join({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}.get(ch, ch) for ch in s)


def js_str(v) -> str:
    """String(v) as JavaScript writes it (99.0 -> '99', True -> 'true')."""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v)


def is_byol(p: dict) -> bool:
    return isinstance(p.get("os_key"), str) and p["os_key"].startswith("rhel")


def byol_tag() -> str:
    return '<span class="bg-sky-900 text-sky-300 px-1.5 py-0.5 rounded text-xs ml-1 font-semibold">BYOL</span>'


def arch_badge(arch) -> str:
    cls = "bg-indigo-900 text-indigo-300" if arch == "arm64" else "bg-gray-700 text-gray-300"
    return f'<span class="{cls} px-2 py-0.5 rounded font-mono text-xs">{esc(arch)}</span>'


def availability_cell(p: dict) -> str:
    url = p.get("marketplace_url")
    url = url if isinstance(url, str) and url.startswith(PP_PREFIX) else None
    if p.get("availability") == "available" and url:
        return f'<a href="{esc(url)}" class="text-yellow-500 hover:underline" rel="noopener noreferrer">AWS Marketplace</a>'
    return '<span class="text-xs text-gray-500 font-semibold uppercase tracking-widest">Coming soon</span>'


def evidence_link(p: dict) -> str:
    """index.html's evidenceLink(): an available Applied row links its evidence page (main() checks the page exists)."""
    if p.get("availability") != "available":
        return ""
    return (f' · <a href="/applied/evidence/{esc(p.get("os_key"))}-{esc(p.get("arch"))}-{esc(p.get("profile"))}/" '
            'class="text-yellow-500 hover:underline">Evidence</a>')


def evidence_cell(p: dict) -> str:
    return f'{p.get("os_key")}-{p.get("arch")}-{p.get("profile")}'


def os_cell(p: dict) -> str:
    return f'<td class="px-4 py-3 font-semibold text-white">{esc(p.get("os"))}{byol_tag() if is_byol(p) else ""}</td>'


def rows(cells: list[list[str]]) -> str:
    out = []
    for tr_cls, tds in cells:
        out.append(f'{IND}<tr class="{tr_cls}">\n' + "".join(f"{IND}    {td}\n" for td in tds) + f"{IND}</tr>\n")
    return "\n" + "".join(out) + " " * 24


def base_rows(cat: dict) -> str:
    ps = [p for p in cat["products"] if p.get("line") == "stigready" and p.get("profile") == "base"
          and p.get("os_key") != "windows-2022"]
    return rows([("hover:bg-gray-800 transition", [
        os_cell(p), f'<td class="px-4 py-3">{arch_badge(p.get("arch"))}</td>',
        f'<td class="px-4 py-3 text-sm">{availability_cell(p)}</td>']) for p in ps])


def applied_rows(cat: dict) -> str:
    g = cat.get("generated")
    label = g[:7] if isinstance(g, str) and len(g) >= 7 else "unknown"
    ps = [p for p in cat["products"] if p.get("line") == "stigapplied" and p.get("os_key") != "windows-2022"]
    out = []
    for p in ps:
        score = f'{esc(p["score"])}%' if p.get("score") is not None else "—"
        fips = '<span class="text-green-400 font-medium">✓</span>' if p.get("fips") else '<span class="text-gray-600">—</span>'
        out.append(("hover:bg-gray-800 transition", [
            os_cell(p), f'<td class="px-4 py-3">{arch_badge(p.get("arch"))}</td>',
            f'<td class="px-4 py-3 text-gray-300 text-sm">{esc(p.get("benchmark"))}</td>',
            f'<td class="px-4 py-3 font-mono text-green-400">{score}<span class="text-gray-500 text-xs ml-1">build {esc(label)}</span></td>',
            f'<td class="px-4 py-3 text-sm">{fips}</td>',
            f'<td class="px-4 py-3 text-sm">{availability_cell(p)}{evidence_link(p)}</td>']))
    return rows(out)


def profile_summary(profiles) -> str:
    if not profiles:
        return '<span class="text-gray-600">—</span>'
    out = []
    for p in profiles:
        labelled = p.get("score_pct") is not None and p.get("role_version")
        score = f'{esc(p["score_pct"])}%' if labelled else ("CI ✓" if p.get("verify_note") else "—")
        arch = f' <span class="text-gray-500">{esc(p["arch"])}</span>' if p.get("arch") else ""
        img = f', image v{esc(p["image_version"])}' if p.get("image_version") else ""
        built = f' <span class="text-gray-500">(role {esc(p["role_version"])}{img})</span>' if labelled else ""
        out.append(f'<span class="inline-block mr-2 mb-1"><code class="text-yellow-400/90">{esc(p.get("profile"))}</code>'
                   f'{arch} <span class="text-green-400">{score}</span>{built}</span>')
    return "".join(out)


def factory_rows(fac: dict) -> str:
    return rows([("hover:bg-gray-900/50 transition", [
        f'<td class="px-4 py-3 font-mono text-sm text-white">{esc(c.get("matrix_role"))}</td>',
        f'<td class="px-4 py-3 text-xs">{profile_summary(c.get("profiles"))}</td>',
        f'<td class="px-4 py-3"><a href="https://github.com/{esc(c.get("github_repo"))}" class="text-yellow-500 hover:underline">{esc(c.get("github_repo"))}</a></td>'])
        for c in fac["cells"]])


def role_list(fac: dict) -> str:
    out = []
    for c in fac["cells"]:
        vis = "private" if c.get("role_repo_visibility") == "private" else "public"
        vis_cls = "text-green-400" if vis == "public" else "text-gray-500"
        out.append(f'{LI_IND}<li class="bg-gray-900/60 border border-gray-700 rounded-lg px-3 py-3">\n'
                   f'{LI_IND}    <a href="https://github.com/{esc(c.get("github_repo"))}" class="font-mono text-yellow-500 hover:underline text-sm">{esc(c.get("github_repo"))}</a>\n'
                   f'{LI_IND}    <div class="text-xs text-gray-500 mt-1">{esc(c.get("matrix_role"))} · <span class="{vis_cls}">{vis}</span></div>\n'
                   f'{LI_IND}</li>\n')
    return "\n" + "".join(out) + " " * 16


def render(page: str, cat: dict, fac: dict) -> tuple[str, list[str]]:
    problems = []
    blocks = [("tbody", "base-tbody", base_rows(cat)), ("tbody", "applied-tbody", applied_rows(cat)),
              ("tbody", "stigforge-tbody", factory_rows(fac)), ("ul", "stigforge-role-list", role_list(fac))]
    for tag, ident, inner in blocks:
        pat = re.compile(rf'(<{tag} id="{ident}"[^>]*>)(.*?)(</{tag}>)', re.S)
        found = pat.findall(page)
        if len(found) != 1:
            problems.append(f'index.html: expected one <{tag} id="{ident}">, found {len(found)}')
            continue
        page = pat.sub(lambda m: m.group(1) + inner + m.group(3), page, count=1)
    return page, problems


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="compare, write nothing")
    ap.add_argument("--root", type=Path, default=ROOT)
    a = ap.parse_args(argv)
    index = a.root / "index.html"
    cat = json.loads((a.root / "catalog.json").read_text(encoding="utf-8"))
    fac = json.loads((a.root / "stigforge-factory.json").read_text(encoding="utf-8"))
    if not isinstance(cat.get("products"), list) or not isinstance(fac.get("cells"), list):
        print("render-homepage-tables: catalog.json needs products[] and stigforge-factory.json cells[]", file=sys.stderr)
        return 1
    # Every evidence link the Applied table carries must be a page applied/evidence/ has (no dead links). The check
    # runs only when that tree is present under --root (the CINC guard copies index.html alone into a scratch dir).
    if (a.root / "applied" / "evidence").is_dir():
        dead = [evidence_cell(p) for p in cat["products"] if p.get("line") == "stigapplied" and p.get("os_key") != "windows-2022"
                and evidence_link(p) and not (a.root / "applied" / "evidence" / evidence_cell(p) / "index.html").is_file()]
        if dead:
            print("render-homepage-tables: available Applied rows with no evidence page: " + ", ".join(dead), file=sys.stderr)
            return 1
    old = index.read_text(encoding="utf-8")
    new, problems = render(old, cat, fac)
    if problems:
        print("render-homepage-tables: " + "; ".join(problems), file=sys.stderr)
        return 1
    if a.check:
        if new != old:
            print("render-homepage-tables --check: index.html tables differ from catalog.json / stigforge-factory.json "
                  "(run scripts/render-homepage-tables.py)", file=sys.stderr)
            return 1
        print("render-homepage-tables --check: OK")
        return 0
    if new != old:
        index.write_text(new, encoding="utf-8")
    print(f"render-homepage-tables: index.html {'updated' if new != old else 'already current'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
