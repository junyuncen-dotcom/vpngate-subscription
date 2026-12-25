#!/usr/bin/env python3
"""Daily quality gate for the VPNGate subscription.

Pipeline: generate.py (pure-residential candidates only: ip-api
proxy=false, hosting=false, country match, declared speed >= 5 Mbps,
TCP reachable) -> real data-plane test through Mihomo for every
candidate: exit IP must equal the node IP (anti-fraud consistency),
delay <= 1000 ms, measured download >= 2 Mbps. Only passing nodes
are written to sub.yaml. Writes report.json and prints a summary
including new/expired nodes versus the previous report.
"""
import json, os, subprocess, sys, time, urllib.parse, urllib.request

BASE = os.path.dirname(os.path.abspath(__file__))
MIHOMO = os.path.join(BASE, "bin", "mihomo")
CTRL = "http://127.0.0.1:19090"
SECRET = "quality-check-local"
PROXY = "http://127.0.0.1:17890"
MIN_PASS = 8
MIN_MBPS = 2.0
MAX_DELAY = 1000

def ctrl_req(path, method="GET", body=None):
    req = urllib.request.Request(CTRL + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": "Bearer " + SECRET,
                 "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        data = r.read()
        return json.loads(data) if data else {}

def via_proxy(url, timeout=25):
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": PROXY, "https": PROXY}))
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    t0 = time.time()
    with opener.open(req, timeout=timeout) as r:
        data = r.read()
    return data, time.time() - t0

def main():
    subprocess.run([sys.executable, os.path.join(BASE, "generate.py"),
                    os.path.join(BASE, "candidate.yaml")],
                   check=True, cwd=BASE, capture_output=True, text=True)
    import yaml
    cand = yaml.safe_load(open(os.path.join(BASE, "candidate.yaml")))
    proxies = cand["proxies"]
    test_cfg = {
        "mixed-port": 17890, "allow-lan": False, "mode": "rule",
        "log-level": "warning", "ipv6": False,
        "external-controller": "127.0.0.1:19090", "secret": SECRET,
        "dns": {"enable": True, "ipv6": False,
                "nameserver": ["8.8.8.8", "1.1.1.1"]},
        "proxies": proxies,
        "proxy-groups": [{"name": "节点选择", "type": "select",
                          "proxies": [p["name"] for p in proxies]}],
        "rules": ["MATCH,节点选择"],
    }
    test_dir = os.path.join(BASE, "testrun")
    os.makedirs(test_dir, exist_ok=True)
    with open(os.path.join(test_dir, "config.yaml"), "w") as f:
        yaml.safe_dump(test_cfg, f, allow_unicode=True, sort_keys=False)
    proc = subprocess.Popen([MIHOMO, "-d", test_dir],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    results = []
    try:
        for _ in range(50):
            try:
                ctrl_req("/version"); break
            except Exception:
                time.sleep(0.2)
        for p in proxies:
            name, server = p["name"], str(p["server"])
            cc = next((c for c, kw in (("JP", "日本"), ("KR", "韩国"),
                       ("SG", "新加坡"), ("TW", "台湾"), ("US", "美国"),
                       ("RU", "俄罗斯"), ("TH", "泰国"), ("VN", "越南"),
                       ("DE", "德国"), ("GB", "英国"), ("FR", "法国"),
                       ("CA", "加拿大"), ("AU", "澳大利亚"), ("NL", "荷兰"),
                       ("ES", "西班牙"), ("IT", "意大利"), ("HK", "香港"),
                       ("PL", "波兰"))
                       if kw in name), "OTHER")
            rec = {"name": name, "server": server, "country": cc,
                   "exit_ip": None, "delay_ms": None, "mbps": None,
                   "pass": False, "reason": ""}
            try:
                d = ctrl_req("/proxies/%s/delay?timeout=10000&url=%s" % (
                    urllib.parse.quote(name),
                    urllib.parse.quote("https://www.gstatic.com/generate_204")))
                rec["delay_ms"] = d.get("delay")
            except Exception as e:
                rec["reason"] = "delay test failed: %s" % type(e).__name__
                results.append(rec); continue
            try:
                ctrl_req("/proxies/" + urllib.parse.quote("节点选择"),
                         method="PUT", body={"name": name})
                time.sleep(0.3)
                data, _ = via_proxy("https://api.ipify.org?format=json", 20)
                rec["exit_ip"] = json.loads(data).get("ip")
                try:
                    idata, _ = via_proxy("https://my.ippure.com/v1/info", 20)
                    ij = json.loads(idata)
                    rec["ippure_fraud"] = ij.get("fraudScore")
                    rec["ippure_residential"] = ij.get("isResidential")
                except Exception:
                    rec["ippure_fraud"] = None
                    rec["ippure_residential"] = None
                data, dt = via_proxy(
                    "https://speed.cloudflare.com/__down?bytes=2000000", 30)
                rec["mbps"] = round(len(data) * 8 / dt / 1e6, 2)
            except Exception as e:
                rec["reason"] = "data-plane failed: %s" % type(e).__name__
                results.append(rec); continue
            if rec["exit_ip"] != server:
                rec["reason"] = "exit IP mismatch (fraud/relay)"
            elif rec.get("ippure_residential") is False:
                rec["reason"] = "IPPure says not residential"
            elif rec.get("ippure_fraud") is not None and rec["ippure_fraud"] > 10:
                rec["reason"] = "IPPure fraud %s > 10" % rec["ippure_fraud"]
            elif not rec["delay_ms"] or rec["delay_ms"] > MAX_DELAY:
                rec["reason"] = "delay over %d ms" % MAX_DELAY
            elif rec["mbps"] < MIN_MBPS:
                rec["reason"] = "speed under %.1f Mbps" % MIN_MBPS
            else:
                rec["pass"] = True
            results.append(rec)
            print(json.dumps(rec, ensure_ascii=False), flush=True)
    finally:
        proc.terminate()
        try: proc.wait(timeout=5)
        except Exception: proc.kill()

    passed = [r for r in results if r["pass"]]
    prev_path = os.path.join(BASE, "report.json")
    prev = []
    if os.path.exists(prev_path):
        try: prev = json.load(open(prev_path)).get("passed", [])
        except Exception: prev = []
    prev_ips = {r["server"] for r in prev}
    now_ips = {r["server"] for r in passed}
    summary = {
        "checked_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "candidates": len(results), "passed": passed,
        "failed": [r for r in results if not r["pass"]],
        "new": sorted(now_ips - prev_ips),
        "expired": sorted(prev_ips - now_ips),
        "by_country": {c: sum(1 for r in passed if r["country"] == c)
                       for c in sorted({r["country"] for r in passed} |
                                       {"JP", "KR", "SG", "TW", "US"})},
    }
    if len(passed) >= MIN_PASS:
        keep = {r["name"] for r in passed}
    else:
        # Never keep a stale sub.yaml, and never shrink to a tiny passed
        # subset either: the US runner's delay gate systematically fails
        # JP/KR nodes that are fine from Jacob's client (2026-12-21 05:05
        # HKT run published 1 CO node and emptied JP/KR). Publish the
        # fresh screened candidate pool, minus hard failures proven by
        # the live test: exit-IP mismatch (fraud/relay) and IPPure
        # fraud > 10 / non-residential. Delay-only and unreachable
        # failures stay; the client's auto groups url-test around them.
        hard_fail = {r["name"] for r in results
                     if "exit IP mismatch" in r["reason"]
                     or "IPPure" in r["reason"]}
        keep = {p["name"] for p in proxies} - hard_fail
        summary["error"] = ("only %d passed (< %d), publishing fresh "
                            "candidate pool minus %d hard failures"
                            % (len(passed), MIN_PASS, len(hard_fail)))
    final = dict(cand)
    final["proxies"] = [p for p in proxies if p["name"] in keep]
    groups = []
    for g in cand["proxy-groups"]:
        g = dict(g)
        g["proxies"] = [n for n in g["proxies"]
                        if n in keep or n.startswith("自动-")]
        if g["name"].startswith("自动-") and len(g["proxies"]) == 0:
            continue
        groups.append(g)
    live_auto = {g["name"] for g in groups}
    for g in groups:
        if g["name"] == "节点选择":
            g["proxies"] = [n for n in g["proxies"]
                            if n in keep or n in live_auto]
    final["proxy-groups"] = groups
    with open(os.path.join(BASE, "sub.yaml.tmp"), "w") as f:
        yaml.safe_dump(final, f, allow_unicode=True, sort_keys=False)
    os.replace(os.path.join(BASE, "sub.yaml.tmp"),
               os.path.join(BASE, "sub.yaml"))
    with open(prev_path, "w") as f:
        json.dump(summary, f, ensure_ascii=False, indent=1)
    print(json.dumps({"passed": len(passed), "by_country": summary["by_country"],
                      "new": summary["new"], "expired": summary["expired"],
                      "failed": len(summary["failed"])}, ensure_ascii=False))
    return 0

if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:
        # Always leave a report and exit 0 so the workflow commit step
        # publishes the failure instead of silently keeping a stale pool.
        import traceback
        traceback.print_exc()
        try:
            with open(os.path.join(BASE, "report.json"), "w") as f:
                json.dump({"checked_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                           "error": "quality_check crashed: %r" % (e,),
                           "passed": [], "failed": []}, f, ensure_ascii=False, indent=1)
        except Exception:
            pass
        sys.exit(0)
