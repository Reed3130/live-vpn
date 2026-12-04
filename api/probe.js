// Vercel serverless: odd-hour cycle (12/day). Mirrors scripts/live_probe/probe_live.py filters.
const PROVIDERS = [
  "https://raw.githack.com/igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-all.txt",
  "https://raw.githack.com/igareck/vpn-configs-for-russia/main/WHITE-SNI-RU-all.txt",
  "https://raw.githack.com/igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-checked.txt",
  "https://raw.githack.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
];
const EXTRA_URL = "https://raw.githubusercontent.com/Diversan313/apex-parser/main/subs/main/alive_bs.txt"; // вместо white
const LINK_RE = /(?:vless|vmess|trojan|ss|ssr|hysteria2|hy2|tuic|wireguard):\/\/[^\s<>"']+/gi;
const ALLOW = new Set(["vless","vmess","trojan","ss","ssr","hysteria2","hy2","tuic","wireguard"]);
const DENY_SCHEME = new Set(["naive","naive+https","naive+http","mieru","trusttunnel","sudoku","masque","h3","quic-masque","anytls","juicity","brook","hysteria","hy","shadowtls","ssh","snell"]);
const UA_RE = /\bua\b|\bukr\b|ukraine|ukrainian|украин|україн|ки[еє]в|київ|kyiv|kiev|\.ua\b|🇺🇦/i;
const INACT_RE = /\binactive\b|\bdisabled\b|\boffline\b|\bexpired\b|\bdead\b|\bdown\b|неактив|отключ|выключ/i;
const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

function b64pad(s) {
  let t = s.replace(/-/g, "+").replace(/_/g, "/");
  while (t.length % 4) t += "=";
  try { return Buffer.from(t, "base64").toString("utf8"); } catch { return ""; }
}
function extract(text) {
  const out = [];
  const m = text.match(LINK_RE) || [];
  out.push(...m);
  // try base64 whole-file
  if (m.length < 5 && text.length > 40 && !text.includes("://")) {
    const dec = b64pad(text.trim());
    if (dec) out.push(...(dec.match(LINK_RE) || []));
  }
  return out;
}
function scheme(link) {
  const i = link.indexOf("://");
  return (i > 0 ? link.slice(0, i) : "").toLowerCase();
}
function ok(link) {
  const s = scheme(link);
  if (!ALLOW.has(s) || DENY_SCHEME.has(s)) return false;
  if (UA_RE.test(link) || INACT_RE.test(link)) return false;
  if (link.length < 20 || link.length > 8000) return false;
  if (/\s/.test(link) || /</.test(link)) return false;
  if (s === "vless" || s === "trojan") {
    const rest = link.split("://")[1] || "";
    const id = rest.split("@")[0] || "";
    if (id && !UUID_RE.test(id) && s === "vless") return false;
  }
  return true;
}
function dedupe(links) {
  const seen = new Set();
  const out = [];
  for (const l of links) {
    const k = l.trim();
    if (!k || seen.has(k)) continue;
    seen.add(k);
    out.push(k);
  }
  return out;
}
async function fetchText(url) {
  const r = await fetch(url, { headers: { "User-Agent": "AVK-VPN-live-probe/vercel/1.0" }, redirect: "follow" });
  if (!r.ok) throw new Error(`HTTP ${r.status} ${url}`);
  return await r.text();
}
async function ghPut(path, content, token, message) {
  const api = `https://api.github.com/repos/Reed3130/live-vpn/contents/${path}`;
  let sha;
  try {
    const g = await fetch(api, { headers: { Authorization: `Bearer ${token}`, Accept: "application/vnd.github+json" } });
    if (g.ok) sha = (await g.json()).sha;
  } catch {}
  const body = {
    message,
    content: Buffer.from(content, "utf8").toString("base64"),
    branch: "main",
  };
  if (sha) body.sha = sha;
  const r = await fetch(api, {
    method: "PUT",
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: "application/vnd.github+json",
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
  });
  if (!r.ok) {
    const t = await r.text();
    throw new Error(`gh put ${path}: ${r.status} ${t.slice(0, 200)}`);
  }
  return r.status;
}

module.exports = async function handler(req, res) {
  // Vercel Cron sends Authorization: Bearer CRON_SECRET if set
  const secret = process.env.CRON_SECRET;
  if (secret) {
    const auth = req.headers["authorization"] || "";
    if (auth !== `Bearer ${secret}`) {
      // allow manual ?key=
      const q = req.query || {};
      if (q.key !== secret) return res.status(401).json({ error: "unauthorized" });
    }
  }
  const token = process.env.GH_TOKEN || process.env.GITHUB_TOKEN || process.env.LIVE_VPN_PUSH_TOKEN;
  if (!token) return res.status(500).json({ error: "no GH_TOKEN" });

  const started = Date.now();
  let raw = [];
  const errors = [];
  for (const u of PROVIDERS) {
    try {
      const t = await fetchText(u);
      const links = extract(t);
      raw.push(...links);
    } catch (e) {
      errors.push(String(e.message || e));
    }
  }
  try {
    const wt = await fetchText(EXTRA_URL);
    raw.push(...extract(wt));
  } catch (e) {
    errors.push("extra:" + (e.message || e));
  }
  const before = raw.length;
  raw = dedupe(raw).filter(ok);
  const body = raw.join("\n") + (raw.length ? "\n" : "");
  await ghPut("live.txt", body, token, `chore: live.txt (Vercel odd-hour) n=${raw.length}`);
  const status = {
    ts: new Date().toISOString(),
    source: "vercel",
    raw: before,
    live: raw.length,
    ms: Date.now() - started,
    errors: errors.slice(0, 5),
  };
  try {
    await ghPut("scripts/live_probe/status.json", JSON.stringify(status, null, 2) + "\n", token, "chore: status (Vercel)");
  } catch {}
  return res.status(200).json(status);
};
