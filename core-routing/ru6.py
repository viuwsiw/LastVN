"""Render additive WireGuard-over-IPv6 links and Xray fragments. Does not install them."""
import argparse
import base64
import ipaddress
import json
import re
import subprocess
from pathlib import Path
import sys

INNER = {"ru": "fd42:4c56:72::1", "nl": "fd42:4c56:72::2", "de": "fd42:4c56:72::3"}
PORT = 51877
SOCKS = 11086


def ipv6(value):
    addr = ipaddress.IPv6Address(value)
    if not addr.is_global or addr.is_multicast:
        raise ValueError(f"Expected a global unicast IPv6 address: {addr}")
    return str(addr)


def render(role, nodes, private):
    for name in INNER:
        node = nodes[name]
        node["address"] = ipv6(node["address"])
        if len(base64.b64decode(node["public"], validate=True)) != 32:
            raise ValueError(f"Invalid public key for {name}")
    for field in ("address", "public"):
        if len({nodes[name][field] for name in INNER}) != len(INNER):
            raise ValueError(f"Duplicate {field}")
    if len(base64.b64decode(private, validate=True)) != 32:
        raise ValueError("Invalid local private key")
    lines = ["[Interface]", f"PrivateKey = {private}", f"Address = {INNER[role]}/128", "MTU = 1280"]
    if role == "ru":
        lines.append(f"ListenPort = {PORT}")
        guard = f"INPUT ! -i %i -d {INNER['ru']}/128 -j DROP"
        lines.extend([f"PostUp = ip6tables -w -I {guard}", f"PostDown = ip6tables -w -D {guard}"])
        peers = ("nl", "de")
    else:
        peers = ("ru",)
    for name in peers:
        lines.extend(["", "[Peer]", "PublicKey = " + nodes[name]["public"], f"AllowedIPs = {INNER[name]}/128"])
        if role != "ru":
            lines.extend([f"Endpoint = [{nodes[name]['address']}]:{PORT}", "PersistentKeepalive = 25"])
    return "\n".join(lines) + "\n"


def fragment(role, domains, nodes):
    if role != "ru":
        return {"outbounds": [{"tag": "ru-dual", "protocol": "socks", "settings": {
            "servers": [{"address": INNER["ru"], "port": SOCKS}]}}],
            "routing": {"rules": [{"type": "field", "domain": domains, "outboundTag": "ru-dual"}]}}
    blocked = ["geoip:private", "100.64.0.0/10", "224.0.0.0/4", "240.0.0.0/4",
               "::/96", "64:ff9b::/96", "ff00::/8",
               "92.243.74.67", "193.233.250.22", "213.108.21.54", *(ipv6(n["address"]) for n in nodes.values())]
    cfg = {"log": {"access": "none", "loglevel": "warning"},
            "inbounds": [{"listen": INNER["ru"], "port": SOCKS, "protocol": "socks",
                          "settings": {"auth": "noauth", "udp": True, "ip": INNER["ru"]}}],
            "outbounds": [{"protocol": "freedom", "settings": {"targetStrategy": "ForceIPv4",
                           "finalRules": [{"action": "block", "ip": blocked}]}}]}

    return ipv4_only(cfg)


def ipv4_only(cfg):
    """Keep the internal IPv6 listener. Reject IPv6 literals at the public exit."""
    out, = cfg["outbounds"]
    settings = out["settings"]
    guard, = settings["finalRules"]
    if (out["protocol"] != "freedom" or guard["action"] != "block"
            or "geoip:private" not in guard["ip"]
            or settings.get("targetStrategy") not in ("ForceIPv6v4", "ForceIPv4")
            or "redirect" in settings or "proxySettings" in out):
        raise ValueError("Custom RU policy preserved")
    settings["targetStrategy"] = "ForceIPv4"
    guard["ip"] = list(dict.fromkeys([*guard["ip"], "::/0", "198.18.0.0/15"]))
    return cfg


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=INNER)
    parser.add_argument("nodes", type=Path, help="JSON with ru, nl, de, each containing address and public")
    parser.add_argument("output", type=Path, help="new directory, one per node")
    parser.add_argument("--domain", action="append", default=[], help="additional verified application hostname")
    args = parser.parse_args()
    nodes = json.loads(args.nodes.read_text())
    key = sys.stdin.readline().strip()
    if subprocess.check_output(["wg", "pubkey"], input=key+"\n", text=True).strip() != nodes[args.role]["public"]:
        parser.error("Local key does not match the inventory")
    wg = render(args.role, nodes, key)
    domains = ["domain:gosuslugi.ru"]
    for host in args.domain:
        if not re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z0-9-]+", host):
            parser.error("Expected a DNS hostname")
        domains.append("domain:" + host)
    config = fragment(args.role, domains, nodes)
    args.output.mkdir(mode=0o700)
    (args.output/"lv-ru6.conf").write_text(wg)
    (args.output/"lv-ru6.conf").chmod(0o600)
    (args.output/"xray.json").write_text(json.dumps(config, indent=2)+"\n")
