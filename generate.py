#!/usr/bin/env python3
"""Generate a Mihomo/FlClash YAML from the public VPN Gate list.

Written for Jacob's one-off subscription: JP/KR are the thick pools in
VPN Gate; SG/TW/US are included because he asked for those countries in
the URnetwork work, with empty/thin pools reported honestly.
"""
import base64, concurrent.futures, csv, hashlib, io, ipaddress, json, re, socket, sys
import urllib.request

ENDPOINTS = ["https://www.vpngate.net/api/iphone/", "https://www.vpngate.jp/api/iphone/",
             "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/data/vpngate.csv"]
CAPS = {"JP": 16, "TW": 8, "SG": 8, "KR": 16, "US": 8}
DEFAULT_CAP = 8  # any other country: quality nodes welcome, no region limit
TOKEN = re.compile(r"^[A-Za-z0-9._:-]+$")

def fetch_rows():
    rows = {}
    if len(sys.argv) > 2:  # local CSV snapshot (e.g. HTTPS mirror)
        with open(sys.argv[2], encoding="utf-8", errors="replace") as f:
            text = f.read()
        lines = [l[1:] if l.startswith("#") else l for l in text.splitlines()
                 if l.strip() and not l.startswith("*")]
        for row in csv.DictReader(io.StringIO("\n".join(lines))):
            cc = row.get("CountryShort")
            if not cc or not row.get("IP"):
                continue
            try:
                row["_score"] = int(row["Score"]); row["_speed"] = int(row["Speed"])
                row["_sessions"] = int(row.get("NumVpnSessions") or 0)
                row["_uptime"] = int(row.get("Uptime") or 0)
            except Exception:
                continue
            key = (cc, row["IP"])
            if key not in rows or row["_score"] > rows[key]["_score"]:
                rows[key] = row
        return list(rows.values())
    for url in ENDPOINTS:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                text = r.read().decode("utf-8", "replace")
        except Exception as e:
            print("fetch failed", url, e, file=sys.stderr)
            continue
        lines = [l[1:] if l.startswith("#") else l for l in text.splitlines()
                 if l.strip() and not l.startswith("*")]
        for row in csv.DictReader(io.StringIO("\n".join(lines))):
            cc = row.get("CountryShort")
            if not cc or not row.get("IP"):
                continue
            try:
                row["_score"] = int(row["Score"]); row["_speed"] = int(row["Speed"])
                row["_sessions"] = int(row.get("NumVpnSessions") or 0)
                row["_uptime"] = int(row.get("Uptime") or 0)
            except Exception:
                continue
            key = (cc, row["IP"])
            if key not in rows or row["_score"] > rows[key]["_score"]:
                rows[key] = row
    return list(rows.values())

def parse_ovpn(b64):
    cfg = base64.b64decode("".join(b64.split()), validate=True).decode("utf-8", "replace")
    def block(tag):
        m = re.search(r"<%s>\s*(.*?)\s*</%s>" % (tag, tag), cfg, re.S)
        return m.group(1).strip() if m else None
    remote = re.search(r"^remote\s+(\S+)\s+(\d+)", cfg, re.M)
    proto = re.search(r"^proto\s+([A-Za-z0-9-]+)", cfg, re.M)
    cipher = re.search(r"^cipher\s+(\S+)", cfg, re.M)
    auth = re.search(r"^auth\s+(\S+)", cfg, re.M)
    if not remote or not proto:
        return None
    out = {"server": remote.group(1), "port": int(remote.group(2)),
           "proto": proto.group(1).lower(),
           "cipher": cipher.group(1) if cipher else "AES-128-CBC",
           "auth": (auth.group(1).upper() if auth else "SHA1"),
           "ca": block("ca"), "cert": block("cert"), "key": block("key")}
    if not out["ca"] or not (out["proto"].startswith("tcp") or out["proto"].startswith("udp")):
        return None
    if not all(TOKEN.match(str(out[k])) for k in ("server", "cipher", "auth")):
        return None
    if not 1 <= out["port"] <= 65535:
        return None
    return out

def ip_verdicts(ips):
    verdicts = {}
    for i in range(0, len(ips), 100):
        chunk = ips[i:i + 100]
        body = json.dumps([{"query": ip} for ip in chunk]).encode()
        data = None
        for attempt in range(3):
            req = urllib.request.Request(
                "http://ip-api.com/batch?fields=query,status,proxy,hosting,isp,countryCode",
                data=body, headers={"Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(req, timeout=20) as r:
                    data = json.loads(r.read().decode())
                break
            except Exception as e:
                print("ip-api batch attempt", attempt, "failed:", e, file=sys.stderr)
        if data is None:
            continue
        for item in data:
            if item.get("status") == "success":
                verdicts[item["query"]] = item
    return verdicts


def _fetch_text(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.read().decode("utf-8", "replace")

def _strip_html(html):
    text = re.sub(r"(?is)<(script|style).*?</\1>", " ", html)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", text)

_FRAUD_CACHE = None
def fraud_verdict(ip):
    """Scamalytics + IP2Location fraud gate, cached 7 days in
    fraud_cache.json next to this script. Returns (ok, detail).
    ok=False only on a positive bad verdict; source failures keep
    the node but are reported as unverified."""
    global _FRAUD_CACHE
    import os, time
    cache_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "fraud_cache.json")
    if _FRAUD_CACHE is None:
        try:
            _FRAUD_CACHE = json.load(open(cache_path))
        except Exception:
            _FRAUD_CACHE = {}
    now = int(time.time())
    hit = _FRAUD_CACHE.get(ip)
    if hit and now - hit.get("ts", 0) < 7 * 86400:
        return hit["ok"], hit.get("detail", {})
    detail, ok, verified = {}, True, False
    try:
        text = _strip_html(_fetch_text("https://scamalytics.com/ip/" + ip))
        m = re.search(r"Fraud Score:\s*(\d+)", text)
        if m:
            verified = True
            detail["scamalytics_fraud"] = int(m.group(1))
            if detail["scamalytics_fraud"] > 10:
                ok = False
        for label, key in [("Anonymizing VPN", "vpn"), ("Public Proxy", "pp"),
                           ("Web Proxy", "wp"), ("Datacenter", "dc"),
                           ("Server", "server"), ("Tor Exit Node", "tor")]:
            m = re.search(re.escape(label) + r"\s+(Yes|No|Unknown)\b", text, re.I)
            if m:
                detail["scam_" + key] = m.group(1).capitalize()
                # VPNGate servers are inherently flagged as VPN endpoints;
                # that flag alone does not exclude (it only deprioritizes).
                if detail["scam_" + key] == "Yes" and key != "vpn":
                    ok = False
        hits = [n for n in ("Firehol", "IPsum", "Spamhaus", "X4Bnet",
                            "Barracuda", "SORBS")
                if re.search(re.escape(n) + r"(?:\s+\w+){0,3}?\s+Yes\b", text, re.I)]
        detail["blacklist_hits"] = hits
        if hits:
            ok = False
    except Exception:
        detail["scamalytics"] = "unverified"
    try:
        d = json.loads(_fetch_text("https://api.ip2location.io/?ip=" + ip))
        if "is_proxy" in d:
            verified = True
            detail["ip2_is_proxy"] = d["is_proxy"]
            if d["is_proxy"]:
                ok = False
    except Exception:
        detail["ip2location"] = "unverified"
    detail["verified"] = verified
    _FRAUD_CACHE[ip] = {"ok": ok, "detail": detail, "ts": now}
    try:
        with open(cache_path, "w") as f:
            json.dump(_FRAUD_CACHE, f)
    except Exception:
        pass
    return ok, detail


def load_client_feedback():
    """Jacob's client delay-test feedback (client-verified.json) plus the
    previous sub.yaml node IPs. Used only to rank candidates that already
    pass every gate: proven-alive nodes are retained first, nodes that
    timed out in his client within 24h go last. Gates are unchanged."""
    import os, time
    alive, dead, prev = set(), set(), set()
    base = os.path.dirname(os.path.abspath(__file__))
    try:
        data = json.load(open(os.path.join(base, "client-verified.json")))
        now = time.time()
        for e in data.get("entries", []):
            try:
                from datetime import datetime
                ts = datetime.fromisoformat(e["at"]).timestamp()
            except Exception:
                continue
            age_h = (now - ts) / 3600.0
            if e.get("status") == "alive" and age_h <= 72:
                alive.add(e["ip"])
            elif e.get("status") == "dead" and age_h <= 24:
                dead.add(e["ip"])
    except Exception:
        pass
    try:
        for line in open(os.path.join(base, "sub.yaml")):
            m = re.search(r"server:\s*(\d+\.\d+\.\d+\.\d+)", line)
            if m:
                prev.add(m.group(1))
    except Exception:
        pass
    return alive, dead, prev

def load_ipip_excluded():
    """ipip.nz reference gate: purity<40 or blacklist>=2 excludes."""
    import os
    out=set()
    try:
        data=json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),"ipip-scores.json")))
        for ip,v in data.items():
            if (v.get("purity") is not None and v["purity"]<40) or v.get("blacklist_hits",0)>=2:
                out.add(ip)
    except Exception:
        pass
    return out

def tcp_ok(server, port):
    try:
        with socket.create_connection((server, port), timeout=3):
            return True
    except Exception:
        return False

def indent_block(text, spaces):
    pad = " " * spaces
    return "\n".join(pad + l for l in text.splitlines())

def main():
    rows = fetch_rows()
    candidates = []
    for row in rows:
        if row["HostName"].startswith("public-vpn"):
            continue
        try:
            o = parse_ovpn(row["OpenVPN_ConfigData_Base64"])
        except Exception:
            continue
        if not o:
            continue
        try:
            if str(ipaddress.ip_address(o["server"])) != row["IP"]:
                continue
        except ValueError:
            pass  # hostname remote: keep, unverified
        candidates.append((row, o))
    verdicts = ip_verdicts(sorted({r["IP"] for r, _ in candidates}))

    def tier(row):
        v = verdicts.get(row["IP"])
        if v is None: return 2
        if v.get("hosting"): return 3
        return 1 if v.get("proxy") else 0

    # TCP reachability for tcp nodes (udp left untested, not penalised)
    tcp_targets = [(r["IP"], o["server"], o["port"]) for r, o in candidates
                   if o["proto"].startswith("tcp")]
    reachable = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
        futs = {ex.submit(tcp_ok, s, p): ip for ip, s, p in tcp_targets}
        for f in concurrent.futures.as_completed(futs):
            reachable[futs[f]] = f.result()

    selected, report = {}, {}
    countries = list(CAPS) + sorted({r["CountryShort"] for r, _ in candidates}
                                    - set(CAPS))
    for cc in countries:
        cap = CAPS.get(cc, DEFAULT_CAP)
        pool = [(r, o) for r, o in candidates if r["CountryShort"] == cc
                and verdicts.get(r["IP"], {}).get("countryCode", cc) == cc]
        pool.sort(key=lambda x: (tier(x[0]), -x[0]["_score"]))
        # Pure residential only: ip-api proxy=false AND hosting=false.
        # No proxy-only, unknown, hosting or public-vpn spares, ever.
        # TCP only (UDP chains poorly), actively used and long-lived
        # volunteers first: dead/stale list entries are the main cause
        # of Error nodes in the client.
        _ipip_excl = load_ipip_excluded()
        main_pool = [(r, o) for r, o in pool if tier(r) == 0 and r["IP"] not in _ipip_excl
                     and r["_speed"] >= 5_000_000
                     and r.get("_sessions", 0) >= 10
                     and r.get("_uptime", 0) > 0]
        # TCP first (chains more reliably), UDP kept as fill: the
        # client's own delay test showed UDP nodes working via hy2.
        # Client feedback breaks ties before score: nodes Jacob proved
        # alive in Clash Verge are retained, nodes that timed out there
        # within 24h go last, previously published nodes get stability
        # preference so the pool stops churning proven exits away.
        _alive, _dead, _prev = load_client_feedback()
        main_pool.sort(key=lambda x: (
            1 if x[0]["IP"] in _dead else 0,
            0 if x[1]["proto"].startswith("tcp") else 1,
            0 if x[0]["IP"] in _alive else 1,
            0 if x[0]["IP"] in _prev else 1,
            -x[0]["_score"]))
        clean, flagged, fraud_checked = [], [], 0
        for r, o in main_pool:
            if len(clean) >= cap or fraud_checked >= cap * 3:
                break
            fraud_checked += 1
            ok, detail = fraud_verdict(r["IP"])
            r["_fraud"] = detail
            if not ok:
                continue
            if detail.get("scam_vpn") == "Yes":
                flagged.append((r, o))
            else:
                clean.append((r, o))
        chosen = (clean + flagged)[:cap]
        selected[cc] = chosen
        report[cc] = {
            "candidates": len(pool),
            "clean": sum(1 for r, _ in pool if tier(r) == 0),
            "proxy_only": sum(1 for r, _ in pool if tier(r) == 1),
            "unknown": sum(1 for r, _ in pool if tier(r) == 2),
            "hosting": sum(1 for r, _ in pool if tier(r) == 3),
            "selected": len(chosen),
            "selected_tcp_reachable": sum(1 for r, o in chosen
                                          if o["proto"].startswith("tcp") and reachable.get(r["IP"])),
            "selected_udp_untested": sum(1 for r, o in chosen if o["proto"].startswith("udp")),
            "isps": sorted({verdicts[r["IP"]].get("isp", "?") for r, _ in chosen
                            if r["IP"] in verdicts})[:6],
            "selected_details": [{"ip": r["IP"], "speed_mbps": round(r["_speed"]/1e6,1),
                "sessions": r.get("_sessions"), "proto": o["proto"],
                "fraud": (r.get("_fraud") or {}).get("scamalytics_fraud"),
                "vpn_flag": (r.get("_fraud") or {}).get("scam_vpn"),
                "isp": verdicts.get(r["IP"],{}).get("isp")} for r,o in chosen],
        }

    proxies, groups, all_names, seen_names = [], [], [], set()
    ordered = [c for c in ("JP","TW","SG","KR","US") if selected.get(c)] + sorted(c for c in selected if c not in ("JP","TW","SG","KR","US") and selected[c])
    for cc in ordered:
        names = []
        for i, (row, o) in enumerate(selected[cc], 1):
            label = {"JP": "🇯🇵日本家宽", "KR": "🇰🇷韩国家宽",
                     "SG": "🇸🇬新加坡家宽", "TW": "🇹🇼台湾家宽",
                     "US": "🇺🇸美国家宽", "DE": "🇩🇪德国家宽",
                     "GB": "🇬🇧英国家宽", "FR": "🇫🇷法国家宽",
                     "CA": "🇨🇦加拿大家宽", "AU": "🇦🇺澳大利亚家宽",
                     "NL": "🇳🇱荷兰家宽", "ES": "🇪🇸西班牙家宽",
                     "IT": "🇮🇹意大利家宽", "HK": "🇭🇰香港家宽",
                     "PL": "🇵🇱波兰家宽", "RU": "🇷🇺俄罗斯家宽", "TH": "🇹🇭泰国家宽",
                     "VN": "🇻🇳越南家宽", "ID": "🇮🇩印度尼西亚家宽", "MY": "🇲🇾马来西亚家宽",
                     "PH": "🇵🇭菲律宾家宽", "IN": "🇮🇳印度家宽", "BR": "🇧🇷巴西家宽",
                     "MX": "🇲🇽墨西哥家宽", "AR": "🇦🇷阿根廷家宽", "CL": "🇨🇱智利家宽",
                     "ZA": "🇿🇦南非家宽", "TR": "🇹🇷土耳其家宽", "UA": "🇺🇦乌克兰家宽",
                     "SE": "🇸🇪瑞典家宽", "NO": "🇳🇴挪威家宽", "FI": "🇫🇮芬兰家宽",
                     "DK": "🇩🇰丹麦家宽", "CH": "🇨🇭瑞士家宽", "AT": "🇦🇹奥地利家宽",
                     "BE": "🇧🇪比利时家宽", "CZ": "🇨🇿捷克家宽", "RO": "🇷🇴罗马尼亚家宽",
                     "HU": "🇭🇺匈牙利家宽", "PT": "🇵🇹葡萄牙家宽", "GR": "🇬🇷希腊家宽",
                     "IE": "🇮🇪爱尔兰家宽", "NZ": "🇳🇿新西兰家宽"}.get(cc, cc + "家宽")
            # Stable name from the IP tail so a manual selection in the
            # client keeps pointing at the same exit across daily updates.
            tail = "-".join(row["IP"].split(".")[-2:])
            name = "%s-%s" % (label, tail)
            if name in seen_names:
                name = "%s-%02d" % (label, i)
            seen_names.add(name)
            names.append(name); all_names.append(name)
            p = ['  - name: %s' % json.dumps(name, ensure_ascii=False),
                 "    type: openvpn",
                 "    server: %s" % o["server"],
                 "    port: %d" % o["port"],
                 "    proto: %s" % o["proto"],
                 "    udp: %s" % ("true" if o["proto"].startswith("udp") else "false"),
                 '    username: "vpn"', '    password: "vpn"',
                 "    cipher: %s" % o["cipher"],
                 "    data-ciphers: [%s]" % o["cipher"],
                 "    data-ciphers-fallback: %s" % o["cipher"],
                 "    auth: %s" % o["auth"],
                 '    comp-lzo: "no"',
                 "    ca: |", indent_block(o["ca"], 6)]
            if o["cert"]:
                p += ["    cert: |", indent_block(o["cert"], 6)]
            if o["key"]:
                p += ["    key: |", indent_block(o["key"], 6)]
            proxies.append("\n".join(p))
        if names:
            groups.append("\n".join(
                ['  - name: %s' % json.dumps("自动-" + cc, ensure_ascii=False),
                 "    type: url-test",
                 '    url: "https://www.gstatic.com/generate_204"',
                 "    interval: 300", "    tolerance: 100", "    lazy: false",
                 "    proxies:"] +
                ["      - %s" % json.dumps(n, ensure_ascii=False) for n in names]))
    auto = ["自动-" + cc for cc in ordered if selected[cc]]
    select_group = "\n".join(
        ['  - name: "节点选择"', "    type: select", "    proxies:"] +
        ["      - %s" % json.dumps(n, ensure_ascii=False) for n in auto + all_names])
    yaml = "\n".join([
        "mixed-port: 7890", "allow-lan: false", "mode: rule",
        "log-level: info", "ipv6: false",
        "dns:", "  enable: true", "  ipv6: false",
        "  nameserver:", "    - 8.8.8.8", "    - 1.1.1.1", "",
        "proxies:", "\n".join(proxies), "",
        "proxy-groups:", select_group, "\n".join(groups), "",
        "rules:", "  - MATCH,节点选择", ""])
    out = sys.argv[1] if len(sys.argv) > 1 else "sub.yaml"
    if len(all_names) < 10:
        print("ERROR: only %d usable nodes; keeping previous %s" % (len(all_names), out),
              file=sys.stderr)
        sys.exit(1)
    with open(out + ".tmp", "w") as f:
        f.write(yaml)
    import os
    os.replace(out + ".tmp", out)
    print(json.dumps({"out": out, "total": len(all_names), "report": report},
                     ensure_ascii=False, indent=1))

if __name__ == "__main__":
    main()
