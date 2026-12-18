#!/usr/bin/env python3
"""Build sub-chain.yaml: every VPNGate OpenVPN node dials through an
overseas front relay (dialer-proxy), so the OpenVPN handshake
originates outside mainland China. Fill in the 前置入口 VLESS node
with the real relay address/uuid/path after deploying relay-entry.
"""
import os, yaml

BASE = os.path.dirname(os.path.abspath(__file__))
cfg = yaml.safe_load(open(os.path.join(BASE, "sub.yaml")))
front = {
    "name": "境外前置入口（待填）",
    "type": "vless",
    "server": "your-relay.example.com",
    "port": 443,
    "uuid": "00000000-0000-4000-8000-000000000000",
    "network": "ws",
    "tls": True,
    "servername": "your-relay.example.com",
    "ws-opts": {"path": "/ws-vpngate", "headers": {"Host": "your-relay.example.com"}},
    "udp": False,
}
for p in cfg["proxies"]:
    p["dialer-proxy"] = "前置入口"
cfg["proxies"].insert(0, front)
cfg["proxy-groups"].insert(0, {"name": "前置入口", "type": "select",
                               "proxies": ["境外前置入口（待填）"]})
out = os.path.join(BASE, "sub-chain.yaml")
with open(out, "w") as f:
    yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
print("wrote", out, "proxies", len(cfg["proxies"]))
