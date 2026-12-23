#!/usr/bin/env python3
"""Enhance probe_live.py: white.txt + light TCP after filters. No Бесплатный filter."""
from pathlib import Path

p = Path(__file__).with_name("probe_live.py")
t = p.read_text(encoding="utf-8")

# Remove Бесплатный / free filter if previously injected
if "бесплат" in t:
    marker = 'blob = (low + " " + frag + " " + link.lower())'
    if marker in t:
        start = t.find(marker)
        line_start = t.rfind("\n", 0, start) + 1
        end = t.find('if low == "none" or frag == "none":', start)
        if end > line_start:
            t = t[:line_start] + t[end:]
            print("removed Бесплатный filter block")

if "white.txt (repo)" not in t:
    n2 = 'print(f"[1/download] FAIL {url[:60]}: {e}", flush=True)\n'
    add = (
        n2
        + "\n"
        + '    white = ROOT / "white.txt"\n'
        + "    if white.is_file():\n"
        + "        try:\n"
        + '            found = extract_links(white.read_text(encoding="utf-8", errors="ignore"))\n'
        + '            print(f"[1/download] +{len(found)} from white.txt (repo)", flush=True)\n'
        + "            raw.extend(found)\n"
        + "        except Exception as e:\n"
        + '            print(f"[1/download] white.txt FAIL: {e}", flush=True)\n'
        + "\n"
    )
    if n2 in t:
        t = t.replace(n2, add, 1)
        print("added white.txt")

LIGHT_LINES = [
    "",
    "def light_tcp_ping(links: list[str], timeout: float = 1.2, max_workers: int = 64) -> list[str]:",
    '    """After structural filters: keep only hosts that accept TCP connect (light)."""',
    "    import socket",
    "    from concurrent.futures import ThreadPoolExecutor, as_completed",
    "",
    "    def one(link: str):",
    "        hp = extract_host_port(link)",
    "        if not hp:",
    "            return None",
    "        host, port = hp",
    "        try:",
    "            with socket.create_connection((host, int(port)), timeout=timeout):",
    "                return link",
    "        except Exception:",
    "            return None",
    "",
    "    if not links:",
    "        return []",
    "    ok: list[str] = []",
    "    with ThreadPoolExecutor(max_workers=max_workers) as ex:",
    "        futs = [ex.submit(one, lk) for lk in links]",
    "        for fut in as_completed(futs):",
    "            r = fut.result()",
    "            if r:",
    "                ok.append(r)",
    '    print(f"[3/tcp] light ping {len(links)}→{len(ok)} (timeout={timeout}s workers={max_workers})", flush=True)',
    "    return ok",
    "",
    "",
]

if "def light_tcp_ping" not in t:
    t = t.replace("\ndef main() -> int:", "\n" + "\n".join(LIGHT_LINES) + "def main() -> int:", 1)
    print("added light_tcp_ping")

if "light_tcp_ping(out)" not in t:
    if "out = apply_filters(raw)" in t:
        t = t.replace(
            "out = apply_filters(raw)",
            "out = apply_filters(raw)\n    out = light_tcp_ping(out)",
            1,
        )
        print("wired light_tcp_ping call")

p.write_text(t, encoding="utf-8")
print("enhance done бесплат=", "бесплат" in t, "light=", "light_tcp_ping" in t)
