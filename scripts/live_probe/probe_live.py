#!/usr/bin/env python3
"""Lives in Reed3130/live-vpn (public). Cycle:
  1) download providers + white
  2) filter (UA, dups, broken, mihomo schemes)
  3) write live.txt
No ping, no parse/pack of configs. Public live-vpn: live.txt + white.txt.
"""
from __future__ import annotations

import base64
import json
import os
import re
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import unquote, urlparse, parse_qs

ROOT = Path(__file__).resolve().parents[2]
PROVIDERS_FILE = Path(__file__).resolve().parent / "providers.txt"
OUT_FILE = ROOT / "live.txt"
META_FILE = Path(__file__).resolve().parent / "status.json"

UA = "AVK-VPN-live-probe/filter-only/1.0"
PROVIDER_DEFAULT = "https://raw.githack.com/igareck/vpn-configs-for-russia/main/WHITE-SNI-RU-all.txt"

LINK_RE = re.compile(
    r"(?:vless|vmess|trojan|ss|ssr|hysteria2|hy2|tuic|wireguard)://[^\s<>\"']+",
    re.IGNORECASE,
)
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

UA_DENY_RE = re.compile(
    r"("
    r"\bua\b|\bukr\b|ukraine|ukrainian|украин|україн|ки[еє]в|київ|kyiv|kiev|"
    r"одес|odesa|odessa|льв[оі]в|lviv|харьк|kharkiv|дніпр|dnipro|"
    r"запор[оі]ж|днепр|херсон|микола|николаев|винниц|ternopil|ivano|"
    r"/ua[_\-]|[_\-]ua[_\-]|country[=:]?ua|cc=ua|geo=ua|"
    r"\.ua\b|🇺🇦"
    r")",
    re.IGNORECASE,
)
UA_FLAG = "🇺🇦"

DENY_PROTO_RE = re.compile(
    r"("
    r"\bnaive(proxy)?\b|naive\+|naive://"
    r"|\bmieru\b|mieru://"
    r"|\btrusttunnel\b|trust[-_]?tunnel"
    r"|\bsudoku\b|sudoku://"
    r"|\bmasque\b|masque://"
    r"|\bech\b|encrypted[-_ ]?client[-_ ]?hello"
    r"|security=ech|ech=1|ech[=:]true"
    r")",
    re.IGNORECASE,
)
DENY_SCHEMES = frozenset({
    "naive", "naive+https", "naive+http", "mieru", "trusttunnel",
    "sudoku", "masque", "h3", "quic-masque", "anytls", "juicity",
    "brook", "hysteria", "hy", "shadowtls", "ssh", "snell",
})
# Mihomo / OpenClash / Xray-compatible schemes only
ALLOW_SCHEMES = frozenset({
    "vless", "vmess", "trojan", "ss", "ssr", "hysteria2", "hy2", "tuic", "wireguard",
})

INACTIVE_RE = re.compile(
    r"("
    r"\binactive\b|\bdisabled\b|\boffline\b|\bexpired\b|\bexpire[ds]?\b|"
    r"\bdead\b|\bdown\b|\bbanned\b|\bblock(ed)?\b|\bdeprec\w*|"
    r"\bnot[-_ ]?working\b|\bunavailable\b|\bmaint(enance)?\b|"
    r"\btest[-_ ]?only\b|\bdummy\b|\bplaceholder\b|"
    r"неактив|отключ|выключ|истёк|истек|просроч|не\s*работ|недосту|"
    r"тех\.?\s*работ|заблок|устарел"
    r")",
    re.IGNORECASE,
)

BAD_SINGLE_NAMES = frozenset({
    "none", "tcp", "reality", "grpc", "xhttp", "ws", "v2raz", "v2ray",
})


def load_provider_urls() -> list[str]:
    urls, seen = [], set()
    if PROVIDERS_FILE.is_file():
        for line in PROVIDERS_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line not in seen:
                seen.add(line)
                urls.append(line)
    if not urls:
        urls = [PROVIDER_DEFAULT]
    return urls


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=45) as resp:
        raw = resp.read()
    text = raw.decode("utf-8", errors="ignore")
    stripped = "".join(text.split())
    if re.fullmatch(r"[A-Za-z0-9+/]+=*", stripped) and len(stripped) > 64:
        try:
            pad = "=" * (-len(stripped) % 4)
            text = base64.b64decode(stripped + pad).decode("utf-8", errors="ignore")
        except Exception:
            pass
    return text


def b64decode_pad(s: str) -> bytes:
    s = s.strip().replace("-", "+").replace("_", "/")
    pad = "=" * (-len(s) % 4)
    return base64.b64decode(s + pad)


def extract_links(text: str) -> list[str]:
    return LINK_RE.findall(text or "")


def extract_host_port(link: str) -> tuple[str, int] | None:
    try:
        scheme, rest = link.split("://", 1)
        scheme = scheme.lower()
        rest = rest.split("#", 1)[0]
        if scheme == "vmess":
            data = json.loads(b64decode_pad(rest).decode("utf-8", errors="ignore"))
            host = str(data.get("add") or data.get("host") or "").strip()
            port = int(data.get("port") or 0)
            if host and port:
                return host, port
            return None
        if scheme == "ss":
            # ss://base64 or ss://method:pass@host:port
            if "@" in rest:
                hostport = rest.rsplit("@", 1)[-1]
            else:
                try:
                    decoded = b64decode_pad(rest.split("?")[0]).decode("utf-8", errors="ignore")
                    hostport = decoded.rsplit("@", 1)[-1] if "@" in decoded else decoded
                except Exception:
                    return None
            hostport = hostport.split("/")[0].split("?")[0]
            if hostport.startswith("["):
                # [ipv6]:port
                m = re.match(r"\[([^\]]+)\]:(\d+)", hostport)
                if not m:
                    return None
                return m.group(1), int(m.group(2))
            if ":" not in hostport:
                return None
            host, port_s = hostport.rsplit(":", 1)
            return host, int(port_s)
        # vless/trojan/tuic/...
        if "@" not in rest:
            return None
        hostport = rest.split("@", 1)[1]
        hostport = hostport.split("/")[0].split("?")[0]
        if hostport.startswith("["):
            m = re.match(r"\[([^\]]+)\]:(\d+)", hostport)
            if not m:
                return None
            return m.group(1), int(m.group(2))
        if ":" not in hostport:
            return None
        host, port_s = hostport.rsplit(":", 1)
        return host.strip(), int(port_s)
    except Exception:
        return None


def link_display_name(link: str) -> str:
    if "#" in link:
        return unquote(link.split("#", 1)[1]).strip()
    if link.lower().startswith("vmess://"):
        try:
            rest = link.split("://", 1)[1].split("#", 1)[0]
            data = json.loads(b64decode_pad(rest).decode("utf-8", errors="ignore"))
            return str(data.get("ps") or "").strip()
        except Exception:
            return ""
    return ""


def is_ukraine_server(link: str) -> bool:
    blob = link
    name = link_display_name(link)
    if UA_FLAG in link or UA_FLAG in name:
        return True
    if UA_DENY_RE.search(name) or UA_DENY_RE.search(blob):
        return True
    return False


def is_inactive_or_disabled(link: str) -> bool:
    name = link_display_name(link)
    if INACTIVE_RE.search(name) or INACTIVE_RE.search(link):
        return True
    return False


def is_bad_display_name(link: str) -> bool:
    name = link_display_name(link)
    low = (name or "").lower().strip()
    frag = ""
    if "#" in link:
        frag = unquote(link.split("#", 1)[1]).lower().strip()
    if low == "none" or frag == "none":
        return True
    cleaned = low.replace("_", " ").replace("-", " ").replace("|", " ")
    tokens = [x for x in cleaned.split() if x]
    if len(tokens) == 1 and tokens[0] in BAD_SINGLE_NAMES:
        return True
    if low in BAD_SINGLE_NAMES:
        return True
    if "none" in low.split():
        return True
    return False


def is_structurally_ok(link: str) -> bool:
    """Неполные / битые: длина, HTML, host:port, UUID vless/trojan, vmess JSON."""
    if not link or len(link) < 20 or len(link) > 8000:
        return False
    if " " in link.strip() or "<" in link or ">" in link or "..." in link:
        return False
    if link.count("://") != 1:
        return False
    scheme = link.split("://", 1)[0].lower()
    if scheme not in ALLOW_SCHEMES:
        return False
    if scheme in DENY_SCHEMES or scheme.startswith("naive"):
        return False
    hp = extract_host_port(link)
    if not hp:
        return False
    host, port = hp
    if not host or port <= 0 or port > 65535:
        return False
    # UUID for vless/trojan (user@host)
    if scheme in ("vless", "trojan"):
        try:
            rest = link.split("://", 1)[1].split("#", 1)[0]
            user = rest.split("@", 1)[0]
            if scheme == "vless" and not UUID_RE.match(user):
                return False
            if scheme == "trojan" and len(user) < 4:
                return False
        except Exception:
            return False
    if scheme == "vmess":
        try:
            rest = link.split("://", 1)[1].split("#", 1)[0]
            data = json.loads(b64decode_pad(rest).decode("utf-8", errors="ignore"))
            if not data.get("id") and not data.get("add"):
                return False
        except Exception:
            return False
    return True



def is_openclash_runnable(link: str) -> bool:
    scheme = link.split("://", 1)[0].lower()
    if scheme == "vless":
        if "@" not in link: return False
        rest = link.split("://", 1)[1].split("#", 1)[0]
        if not UUID_RE.match(rest.split("@", 1)[0]): return False
        hp = extract_host_port(link)
        if not hp: return False
        host, port = hp
        if not (0 < port <= 65535) or host in ("0.0.0.0","127.0.0.1","localhost","::1"): return False
        low = link.lower()
        if "type=none" in low or "network=none" in low or "security=ech" in low or "ech=1" in low:
            return False
        # OpenClash/mihomo: reality без pbk — мёртвый
        if "security=reality" in low and "pbk=" not in low:
            return False
        # type=kcp / mkcp часто ломает клиенты
        if "type=kcp" in low or "type=mkcp" in low or "network=kcp" in low:
            return False
        return True
    if scheme == "vmess":
        try:
            rest = link.split("://", 1)[1].split("#", 1)[0]
            data = json.loads(b64decode_pad(rest).decode("utf-8", errors="ignore"))
            host = str(data.get("add") or data.get("host") or "").strip()
            port = int(data.get("port") or 0)
            uid = str(data.get("id") or "").strip()
            if not host or not (0 < port <= 65535): return False
            if host in ("0.0.0.0","127.0.0.1","localhost"): return False
            if uid and not UUID_RE.match(uid): return False
            net = str(data.get("net") or data.get("type") or "tcp").lower()
            if net in ("none","null",""): return False
            return True
        except Exception:
            return False
    if scheme in ("trojan","ss","ssr"):
        hp = extract_host_port(link)
        return bool(hp and 0 < hp[1] <= 65535 and hp[0] not in ("127.0.0.1","localhost"))
    if scheme in ("hysteria2","hy2","tuic","wireguard"):
        body = link.split("://",1)[1].split("#",1)[0] if "://" in link else ""
        return len(body) >= 8
    return False

def is_valid_link(link: str) -> bool:
    """UA, inactive, deny-протоколы, mihomo/openclash schemes, структура, имена."""
    if not link or not isinstance(link, str):
        return False
    link = link.strip()
    if not link or "://" not in link:
        return False
    if is_ukraine_server(link):
        return False
    if is_inactive_or_disabled(link):
        return False
    if is_bad_display_name(link):
        return False
    if DENY_PROTO_RE.search(link):
        return False
    if not LINK_RE.match(link):
        return False
    try:
        scheme = link.split("://", 1)[0].lower()
    except ValueError:
        return False
    if scheme in DENY_SCHEMES or scheme.startswith("naive"):
        return False
    if scheme not in ALLOW_SCHEMES:
        return False
    if not is_structurally_ok(link):
        return False
    if not is_openclash_runnable(link):
        return False
    return True


def dedupe_links(links: list[str]) -> tuple[list[str], int]:
    """Dedupe by: exact link (no #remark), UUID@host:port, host:port."""
    seen: set[str] = set()
    seen_hp: set[str] = set()
    seen_id: set[str] = set()
    out: list[str] = []
    dups = 0
    for lk in links:
        raw = lk.strip()
        if not raw:
            continue
        # identity without display name
        key = raw.split("#", 1)[0].strip()
        if key in seen:
            dups += 1
            continue
        hp = extract_host_port(raw)
        hp_key = f"{hp[0].lower()}:{hp[1]}" if hp else ""
        # UUID / user part for vless/trojan
        id_key = ""
        try:
            scheme, rest = raw.split("://", 1)
            body = rest.split("#", 1)[0]
            if "@" in body:
                user = body.split("@", 1)[0]
                if hp_key:
                    id_key = f"{user.lower()}@{hp_key}"
        except Exception:
            pass
        if id_key and id_key in seen_id:
            dups += 1
            continue
        if hp_key and hp_key in seen_hp:
            dups += 1
            continue
        seen.add(key)
        if hp_key:
            seen_hp.add(hp_key)
        if id_key:
            seen_id.add(id_key)
        out.append(raw)
    return out, dups


def apply_filters(links: list[str]) -> list[str]:
    """Фильтры: UA → inactive → bad-name → deny-proto → structure → openclash → dedupe."""
    n0 = len(links)
    step = []
    c_ua = c_inact = c_name = c_proto = c_struct = c_oc = 0
    for lk in links:
        if not lk or "://" not in lk:
            c_struct += 1
            continue
        if is_ukraine_server(lk):
            c_ua += 1
            continue
        if is_inactive_or_disabled(lk):
            c_inact += 1
            continue
        if is_bad_display_name(lk):
            c_name += 1
            continue
        if DENY_PROTO_RE.search(lk):
            c_proto += 1
            continue
        scheme = lk.split("://", 1)[0].lower()
        if scheme in DENY_SCHEMES or scheme not in ALLOW_SCHEMES:
            c_proto += 1
            continue
        if not is_structurally_ok(lk):
            c_struct += 1
            continue
        if not is_openclash_runnable(lk):
            c_oc += 1
            continue
        step.append(lk)
    packed, dups = dedupe_links(step)
    print(
        f"[2/filter] in={n0} ua={c_ua} inactive={c_inact} name={c_name} "
        f"proto={c_proto} struct={c_struct} openclash={c_oc} dups={dups} out={len(packed)}",
        flush=True,
    )
    return packed


def write_live(links: list[str]) -> None:
    OUT_FILE.write_text("\n".join(links) + ("\n" if links else ""), encoding="utf-8")


def publish_public_live(links: list[str]) -> None:
    """Push live.txt only to public Reed3130/live-vpn."""
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
    if not token:
        print("[publish] skip: no token", flush=True)
        return
    body = ("\n".join(links) + "\n").encode("utf-8")
    api = "https://api.github.com/repos/Reed3130/live-vpn/contents/live.txt"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": UA,
    }
    sha = None
    try:
        req = urllib.request.Request(api, headers=headers)
        with urllib.request.urlopen(req, timeout=20) as r:
            sha = json.loads(r.read().decode()).get("sha")
    except Exception as e:
        print(f"[publish] get sha: {e}", flush=True)
    payload = {
        "message": f"live.txt filter-only hourly n={len(links)}",
        "content": base64.b64encode(body).decode("ascii"),
        "branch": "main",
    }
    if sha:
        payload["sha"] = sha
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        api, data=data, method="PUT",
        headers={**headers, "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            print(f"[publish] live-vpn live.txt HTTP {r.status} n={len(links)}", flush=True)
    except Exception as e:
        print(f"[publish] FAIL {e}", flush=True)


WHITE_URL = "https://raw.githubusercontent.com/Reed3130/live-vpn/main/white.txt"
WHITE_API = "https://api.github.com/repos/Reed3130/live-vpn/contents/white.txt"


def _token() -> str:
    return (
        os.environ.get("GH_TOKEN")
        or os.environ.get("GITHUB_TOKEN")
        or os.environ.get("LIVE_VPN_PUSH_TOKEN")
        or ""
    )


def fetch_white_links() -> list[str]:
    """Скачать white.txt (API с токеном надёжнее raw-CDN)."""
    token = _token()
    if token:
        try:
            req = urllib.request.Request(
                WHITE_API,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/vnd.github+json",
                    "User-Agent": UA,
                },
            )
            with urllib.request.urlopen(req, timeout=25) as r:
                data = json.loads(r.read().decode())
                text = base64.b64decode(data.get("content") or "").decode("utf-8", errors="ignore")
                found = extract_links(text)
                print(f"[2/white] API +{len(found)}", flush=True)
                return found
        except Exception as e:
            print(f"[2/white] API fail: {e}", flush=True)
    try:
        text = fetch(WHITE_URL)
        found = extract_links(text)
        print(f"[2/white] raw +{len(found)}", flush=True)
        return found
    except Exception as e:
        print(f"[2/white] skip ({e})", flush=True)
        return []


def main() -> int:
    t0 = time.time()
    print("[start] download → filter → live.txt", flush=True)

    # 1) download providers
    urls = load_provider_urls()
    print(f"[1/download] providers={len(urls)}", flush=True)
    raw: list[str] = []
    for url in urls:
        try:
            text = fetch(url)
            found = extract_links(text)
            print(f"[1/download] +{len(found)} from {url[:70]}", flush=True)
            raw.extend(found)
        except Exception as e:
            print(f"[1/download] FAIL {url[:60]}: {e}", flush=True)

    # 1b) white
    white_raw = fetch_white_links()
    raw.extend(white_raw)
    print(f"[1/download] white +{len(white_raw)} total_raw={len(raw)}", flush=True)

    # 2) filter (+ dedupe inside apply_filters)
    before = len(raw)
    out = apply_filters(raw)
    dups = max(0, before - len(out))
    print(
        f"[2/filter] {before}→{len(out)} "
        f"(UA/incomplete/mihomo/broken/dedupe)",
        flush=True,
    )

    # 3) write live
    write_live(out)
    print(f"[3/live] wrote {len(out)} → {OUT_FILE}", flush=True)
    publish_public_live(out)

    meta = {
        "ts": int(time.time()),
        "provider_raw": before - len(white_raw),
        "white_raw": len(white_raw),
        "merged_raw": before,
        "valid": len(out),
        "live": len(out),
        "dups": dups,
        "provider": urls[0] if urls else "",
        "elapsed_s": round(time.time() - t0, 2),
        "mode": "download-filter-live",
    }
    META_FILE.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[done] live={len(out)} in {meta['elapsed_s']}s", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
