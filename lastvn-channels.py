#!/usr/bin/env python3
"""Install the additional LastVN profiles on the existing Netherlands VPS."""
MODULE = '"""Extra VLESS endpoints for a single LastVN host."""\nimport ipaddress\nimport json\nimport re\nimport subprocess\nfrom copy import deepcopy\nfrom urllib.parse import parse_qs, quote, urlencode\n\nPORTS = {"vision": 3443, "grpc-reality": 3444, "encrypted": 3445, "self": 3446}\n\nMIXED = {"mixed": (3447, 19447), "mixed-enc": (3448, 19448)}\nALL_PORTS = {**PORTS, **{k: v[0] for k, v in MIXED.items()},\n             **{k + "-local": v[1] for k, v in MIXED.items()}}\n\n\ndef mixed_path(settings, name):\n    return settings["path"].rstrip("/") + "-" + name + "/"\n\n\ndef configure(main, settings, xray):\n    base = main["streamSettings"]\n    if base.get("network") not in ("xhttp", "splithttp") or base.get("security") != "reality":\n        raise ValueError("Expected XHTTP REALITY primary inbound")\n    if "channels" not in settings:\n        output = subprocess.check_output([xray, "vlessenc"], text=True)\n        pairs = re.findall(r\'"(decryption|encryption)":\\s*"([^"]+)"\', output)\n        if [name for name, _ in pairs[:2]] != ["decryption", "encryption"]:\n            raise ValueError("Unsupported vlessenc output")\n        settings["channels"] = dict(pairs[:2])\n    channels = settings["channels"]\n    endpoints = []\n    for name, port in PORTS.items():\n        item = deepcopy(main)\n        item.update(tag="lastvn-extra-" + name, listen="::", port=port)\n        stream = item["streamSettings"]\n        if name in ("vision", "grpc-reality"):\n            stream.pop("xhttpSettings", None)\n            stream["network"] = "raw" if name == "vision" else "grpc"\n        if name == "vision":\n            for client in item["settings"]["clients"]:\n                client["flow"] = "xtls-rprx-vision"\n        elif name == "grpc-reality":\n            stream["grpcSettings"] = {"serviceName": settings["grpc"]}\n        elif name == "encrypted":\n            item["settings"]["decryption"] = channels["decryption"]\n        else:\n            reality = stream["realitySettings"]\n            reality.pop("dest", None)\n            reality.update(target="127.0.0.1:" + str(settings["tls_port"]), serverNames=[settings["hostname"]])\n        endpoints.append(item)\n    for name, (port, local) in MIXED.items():\n        front = deepcopy(main)\n        front.update(tag="lastvn-extra-" + name, listen="::", port=port)\n        front["streamSettings"].pop("xhttpSettings", None)\n        front["streamSettings"]["network"] = "raw"\n        front["settings"]["fallbacks"] = [{"dest": "127.0.0.1:" + str(local)}]\n        backend = deepcopy(main)\n        backend.update(tag="lastvn-extra-" + name + "-local", listen="127.0.0.1", port=local)\n        backend["streamSettings"] = {"network": "xhttp", "xhttpSettings": {"path": mixed_path(settings, name), "mode": "auto"}}\n        if name == "mixed-enc":\n            backend["settings"]["decryption"] = channels["decryption"]\n        endpoints.extend((front, backend))\n    return endpoints\n\ndef links(user, settings):\n    if "channels" not in settings:\n        return\n    original = {k: v[0] for k, v in parse_qs(user.query).items()}\n    if original.get("security") != "reality" or original.get("type") not in ("xhttp", "splithttp"):\n        return\n    for name, label in (("vision","Vision"), ("grpc-reality","gRPC Reality"), ("encrypted","Encryption"), ("self","Self-Steal")):\n        q = dict(original)\n        if name in ("vision", "grpc-reality"):\n            for key in ("extra", "mode", "path", "host"):\n                q.pop(key, None)\n        if name == "vision":\n            q.update(type="tcp", flow="xtls-rprx-vision")\n        elif name == "grpc-reality":\n            q.update(type="grpc", serviceName=settings["grpc"])\n        elif name == "encrypted":\n            q["encryption"] = settings["channels"]["encryption"]\n        else:\n            q["sni"] = settings["hostname"]\n        host = user.hostname\n        if ":" in host:\n            host = "[" + host + "]"\n        yield f"vless://{user.username}@{host}:{PORTS[name]}?{urlencode(q)}#{quote(\'LastVN | \' + label)}"\n\n\ndef nginx_locations(settings):\n    return "".join(\n        f"    location ^~ {mixed_path(settings, name)} {{\\n"\n        f"        proxy_pass http://127.0.0.1:{local};\\n"\n        "        proxy_http_version 1.1;\\n        proxy_buffering off;\\n"\n        "        proxy_request_buffering off;\\n        client_max_body_size 0;\\n"\n        "        proxy_read_timeout 300s;\\n    }\\n"\n        for name, (_, local) in MIXED.items()\n    )\n\n\ndef ipv6_listener(main):\n    if main.get("listen") != "::":\n        return None\n    interfaces = json.loads(subprocess.check_output(["ip", "-j", "-6", "addr", "show", "scope", "global"]))\n    for interface in interfaces:\n        for address in interface.get("addr_info", []):\n            ip = ipaddress.ip_address(address["local"])\n            if ip.is_global and not address.get("tentative") and not address.get("deprecated"):\n                return str(ip)\n    return None\n\n\ndef document(user, settings, name):\n    q = {k: v[0] for k, v in parse_qs(user.query, keep_blank_values=True).items()}\n    reality = {"serverName": q["sni"], "fingerprint": q.get("fp", "chrome"),\n               "publicKey": q["pbk"], "shortId": q.get("sid", "")}\n    xhttp = {"path": q["path"], "mode": "stream-up"}\n    stream = {"network": "xhttp", "security": "reality", "realitySettings": reality,\n              "xhttpSettings": xhttp}\n    address, port = user.hostname, user.port or 443\n    account = {"id": user.username, "encryption": q.get("encryption", "none")}\n    outbound = {"tag": "proxy", "protocol": "vless", "streamSettings": stream}\n    outbounds = [outbound]\n    if name == "fragment":\n        stream["sockopt"] = {"dialerProxy": "fragment"}\n        outbounds.append({"tag": "fragment", "protocol": "freedom",\n                          "settings": {"fragment": {"packets": "tlshello", "length": "100-200", "interval": "1-2"}}})\n    elif name == "relay":\n        if address != "213.108.21.54" or port != 443:\n            raise ValueError("Existing RU relay points to another origin")\n        address = "193.233.250.22"\n    elif name == "ip-split":\n        if not settings.get("channels", {}).get("ipv6") or ipaddress.ip_address(address).version != 4:\n            raise ValueError("Dual-stack address unavailable")\n        download = deepcopy(stream)\n        download.update(address=settings["channels"]["ipv6"], port=port)\n        xhttp["extra"] = {"downloadSettings": download}\n    elif name == "finalmask":\n        address, port = settings["hostname"], settings["tls_port"]\n        outbound["streamSettings"] = {"network": "xhttp", "security": "tls",\n            "tlsSettings": {"serverName": address, "fingerprint": "chrome", "alpn": ["h2", "http/1.1"]},\n            "xhttpSettings": {"path": mixed_path(settings, "mixed"), "mode": "packet-up"},\n            "finalmask": {"tcp": [{"type": "fragment", "settings": {"packets": "tlshello", "length": "100-200", "interval": "1-2"}}]}}\n    elif name in MIXED:\n        path = mixed_path(settings, name)\n        download = deepcopy(stream)\n        download.update(address=address, port=MIXED[name][0])\n        download["xhttpSettings"]["path"] = path\n        extra = {"downloadSettings": download}\n        if name == "mixed-enc":\n            account["encryption"] = settings["channels"]["encryption"]\n            extra["xmux"] = {"maxConnections": 4}\n        address, port = settings["hostname"], settings["tls_port"]\n        outbound["streamSettings"] = {"network": "xhttp", "security": "tls",\n            "tlsSettings": {"serverName": address, "fingerprint": "chrome", "alpn": ["h2", "http/1.1"]},\n            "xhttpSettings": {"path": path, "mode": "packet-up", "extra": extra}}\n    else:\n        raise ValueError("Unknown profile")\n    outbound["settings"] = {"vnext": [{"address": address, "port": port, "users": [account]}]}\n    return {"remarks": "LastVN | " + {"relay": "Relay RU → NL", "fragment": "Fragment", "finalmask": "TLS FinalMask", "ip-split": "IPv4 + IPv6",\n            "mixed": "Split TLS + Reality", "mixed-enc": "Split Encryption XMUX"}[name],\n            "inbounds": [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": {"udp": True}}],\n            "outbounds": outbounds}\n\nfrom urllib.parse import urlsplit\n\ndef xhttp_variants(link):\n    url = urlsplit(link)\n    query = parse_qs(url.query, keep_blank_values=True)\n    if query.get("type") != ["xhttp"] or query.get("security") != ["reality"]:\n        return\n    extra = json.loads(query.get("extra", ["{}"])[0])\n    if not isinstance(extra, dict) or "downloadSettings" in extra:\n        return\n    base = dict(extra)\n    base.pop("xmux", None)\n    for label, options in (\n        ("XHTTP", base),\n        ("XHTTP XMUX", {**base, "xmux": extra.get("xmux", {"maxConnections": 8})}),\n        ("XHTTP Padding", {**base, "xPaddingBytes": "200-800"}),\n    ):\n        q = dict(query)\n        q["extra"] = [json.dumps(options, separators=(",", ":"))]\n        yield url._replace(query=urlencode(q, doseq=True), fragment=quote("LastVN | " + label)).geturl()\n\n\n'
HANDLER = '        formats = parse_qs(location.query).get("format", [])\n        if len(formats) == 1 and formats[0] in ("fragment", "ip-split", "finalmask", "relay", *MIXED):\n            try:\n                if not settings.get("channels"):\n                    raise ValueError("Channels unavailable")\n                data = document(direct_profile(profile), settings, formats[0])\n            except (ValueError, KeyError, StopIteration):\n                self.answer(404, b"Profile unavailable", "text/plain")\n                return\n            self.answer(200, json.dumps(data).encode(), "application/json",\n                        app_metadata(nick, used, quota, rate, uploaded=uploaded))\n            return\n'
import fcntl
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

SBIN = Path("/usr/local/sbin")
SUB = SBIN / "lastos-subscriptions"
LIMITS = SBIN / "lastos-limits"
MANAGER = SBIN / "lastvn"
HELPER = SBIN / "lastvn_channels.py"
XRAY = Path("/usr/local/etc/xray/config.json")
NGINX = Path("/etc/nginx/conf.d/lastvn-ws.conf")
SETTINGS = Path("/etc/lastos-transports.json")


def change(text, old, new):
    if text.count(old) != 1:
        raise ValueError("Unsupported installed version at: " + old[:70])
    return text.replace(old, new, 1)


def sources(sub, limits, manager):
    marker = "import lastvn_channels as channel_set"
    if marker not in sub:
        sub = change(sub, "import base64", marker + "\nimport base64")
        anchor = "        renamed.extend(transport_links(direct_profile(data), settings))"
        sub = change(sub, anchor, anchor + """
        if settings.get("channels"):
            user = direct_profile(data)
            renamed.extend(link for link in channel_set.xhttp_variants(user.geturl())
                           if not link.endswith("%20XHTTP"))
            renamed.extend(channel_set.links(user, settings))""")
        anchor = '        if location.query == "format=hysteria":'
        sub = change(sub, anchor, HANDLER + anchor)
        anchor = '    for rule in config.get("routing", {}).get("rules", []):'
        sub = change(sub, anchor, '''    if settings.get("channels"):
        extra = channel_set.configure(main, settings, XRAY)
        tags = {item["tag"] for item in extra}
        config["inbounds"] = [item for item in config["inbounds"] if item.get("tag") not in tags] + extra
    else:
        tags = set()
''' + anchor)
        sub = change(sub, '*TRANSPORT_TAGS]))', '*TRANSPORT_TAGS, *sorted(tags)]))')
        sub = change(sub, '{options}    location =', '{options}{channel_set.nginx_locations(settings) if settings.get("channels") else ""}    location =')
        anchor = '<a href="{escape(route, quote=True)}?format=hysteria">'
        buttons = ''.join('<a href="{escape(route, quote=True)}?format=' + key + '">' + title + '</a> '
                        for key, title in [('relay','Relay RU → NL'),('fragment','Fragment'),('ip-split','IPv4 + IPv6'),('mixed','Split TLS + Reality'),
                                           ('mixed-enc','Split Encryption XMUX'),('finalmask','TLS FinalMask')])
        sub = change(sub, anchor, buttons + anchor)
    if 'startswith("lastvn-extra-")' not in limits:
        anchor = '    }]\n    old_routing ='
        limits = change(limits, anchor, '    } or item.get("tag", "").startswith("lastvn-extra-")]\n    old_routing =')
    if 'lastvn-extra-vision' not in manager:
        anchor = 'if .settings.clients then .settings.clients += [{id:$id, email:$n}]'
        manager = change(manager, anchor, '.tag as $tag | if .settings.clients then .settings.clients += [({id:$id,email:$n} + (if $tag == "lastvn-extra-vision" then {flow:"xtls-rprx-vision"} else {} end))]')
    return sub, limits, manager


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def replace(path, data, owner):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
    try:
        temporary.write_bytes(data)
        os.chown(temporary, owner[0], owner[1])
        temporary.chmod(owner[2])
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def install():
    import types
    ch = types.ModuleType("channels")
    exec(compile(MODULE, str(HELPER), "exec"), ch.__dict__)
    sub, limits, manager = sources(SUB.read_text(), LIMITS.read_text(), MANAGER.read_text())
    compile(sub, str(SUB), "exec")
    compile(limits, str(LIMITS), "exec")
    run("bash", "-n", input=manager, text=True)
    config = json.loads(XRAY.read_text())
    settings = json.loads(SETTINGS.read_text())
    main = config["inbounds"][0]
    existing = {i.get("tag"): i for i in config["inbounds"]}
    for name, port in ch.ALL_PORTS.items():
        if existing.get("lastvn-extra-" + name, {}).get("port") != port:
            if run("ss", "-Hlnt", "sport = :" + str(port), capture_output=True).stdout.strip():
                raise ValueError(f"TCP {port} already in use")
    extra = ch.configure(main, settings, "/usr/local/bin/xray")
    settings["channels"]["ipv6"] = ch.ipv6_listener(main)
    tags = [i["tag"] for i in extra]
    config["inbounds"] = [i for i in config["inbounds"] if i.get("tag") not in tags] + extra
    for rule in config.get("routing", {}).get("rules", []):
        if rule.get("outboundTag", "").startswith("lastos-limit-"):
            rule["inboundTag"] = list(dict.fromkeys([*rule.get("inboundTag", [main["tag"]]), *tags]))
    nginx = NGINX.read_text()
    locations = ch.nginx_locations(settings)
    if locations not in nginx:
        anchor = "    # END LASTVN TRANSPORTS"
        nginx = change(nginx, anchor, locations + anchor)
    with tempfile.NamedTemporaryFile(suffix=".json", mode="w") as tmp:
        json.dump(config, tmp)
        tmp.flush()
        run("/usr/local/bin/xray", "run", "-test", "-c", tmp.name)
    payload = {HELPER:MODULE, SUB:sub, LIMITS:limits, MANAGER:manager, NGINX:nginx,
               XRAY:json.dumps(config, indent=2)+"\n", SETTINGS:json.dumps(settings, indent=2)+"\n"}
    before = {}
    affected = []
    try:
        for path, content in payload.items():
            old = path.read_bytes() if path.exists() else None
            if old == content.encode():
                continue
            st = path.stat() if old is not None else None
            owner = (st.st_uid, st.st_gid, st.st_mode & 0o777) if st else (0,0,0o644)
            before[path] = old, owner
            replace(path, content.encode(), owner)
        run("nginx","-t")
        for service, action in (("xray","restart"),("nginx","reload"),("lastos-limits","restart"),("lastvn-subscription","restart")):
            affected.append((service, action))
            run("systemctl", action, service)
        for attempt in range(30):
            if all(run("ss","-Hlnt","sport = :" + str(p),capture_output=True).stdout.strip() for p in ch.ALL_PORTS.values()):
                break
            time.sleep(.2)
        else:
            raise RuntimeError("Xray listeners missing")
        for service,_ in affected:
            run("systemctl","is-active","--quiet",service)
    except BaseException:
        for path,(data,owner) in reversed(list(before.items())):
            if data is None:
                path.unlink(missing_ok=True)
            else:
                replace(path,data,owner)
        for service,action in affected:
            subprocess.run(["systemctl",action,service])
        raise
    from shutil import which
    if which("ufw") and run("ufw","status",capture_output=True,text=True,env={**os.environ,"LC_ALL":"C"}).stdout.startswith("Status: active"):
        for port in (*ch.PORTS.values(), *(pair[0] for pair in ch.MIXED.values())):
            run("ufw","allow",f"{port}/tcp")
    print("LastVN channels OK")


if __name__ == "__main__":
    if os.geteuid():
        raise SystemExit("Run as root on the NL VPS")
    with open("/run/lastvn-channels.lock","w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        install()
