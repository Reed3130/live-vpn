#!/usr/bin/env python3
"""Patch probe_live.py: drop names with Бесплатный/free; optional white.txt."""
from pathlib import Path

p = Path(__file__).with_name("probe_live.py")
t = p.read_text(encoding="utf-8")

old = (
    "def is_bad_display_name(link: str) -> bool:\n"
    "    name = link_display_name(link)\n"
    "    low = (name or \"\").lower().strip()\n"
    "    frag = \"\"\n"
    "    if \"#\" in link:\n"
    "        frag = unquote(link.split(\"#\", 1)[1]).lower().strip()\n"
    "    if low == \"none\" or frag == \"none\":\n"
    "        return True\n"
)

new = (
    "def is_bad_display_name(link: str) -> bool:\n"
    "    name = link_display_name(link)\n"
    "    low = (name or \"\").lower().strip()\n"
    "    frag = \"\"\n"
    "    if \"#\" in link:\n"
    "        frag = unquote(link.split(\"#\", 1)[1]).lower().strip()\n"
    "    blob = (low + \" \" + frag + \" \" + link.lower())\n"
    "    if (\"бесплат\" in blob or \"besplat\" in blob or \"free vpn\" in blob"
    " or \"freevpn\" in blob or \"vlessforu\" in blob):\n"
    "        return True\n"
    "    if low == \"none\" or frag == \"none\":\n"
    "        return True\n"
)

if "бесплат" not in t:
    if old not in t:
        raise SystemExit("patch anchor missing in probe_live.py")
    t = t.replace(old, new, 1)

if "white.txt (repo)" not in t:
    n2 = 'print(f"[1/download] FAIL {url[:60]}: {e}", flush=True)\n'
    add = (
        n2
        + "\n"
        + "    white = ROOT / \"white.txt\"\n"
        + "    if white.is_file():\n"
        + "        try:\n"
        + "            found = extract_links(white.read_text(encoding=\"utf-8\", errors=\"ignore\"))\n"
        + "            print(f\"[1/download] +{len(found)} from white.txt (repo)\", flush=True)\n"
        + "            raw.extend(found)\n"
        + "        except Exception as e:\n"
        + "            print(f\"[1/download] white.txt FAIL: {e}\", flush=True)\n"
    )
    if n2 in t:
        t = t.replace(n2, add, 1)

p.write_text(t, encoding="utf-8")
print("patch_filter: ok, бесплат=", "бесплат" in t)
