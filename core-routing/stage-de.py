"""Build and probe an isolated DE candidate from the verified NL snapshot."""
import base64
from contextlib import contextmanager
from copy import deepcopy
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import socket
import subprocess
import tarfile
import tempfile
import time
import uuid
from urllib.parse import parse_qs, urlsplit

DE = "92.243.74.67"
NL = "213.108.21.54"
CERT = Path("/etc/letsencrypt/live/lastvn-direct-ws")
DIRECT = Path("/etc/lastvn-direct-ws")
XRAY = Path("/usr/local/bin/xray")
if not XRAY.exists():
    XRAY = Path("/usr/local/lib/lastvn-direct/xray")
    os.environ["XRAY_LOCATION_ASSET"] = str(XRAY.parent)
HERE = Path(__file__).resolve().parent


def read_config(path):
    return json.loads(path.read_bytes())


def inventory():
    units = subprocess.check_output(["systemctl", "list-units", "--no-legend", "--plain",
                                     "--state=active", "--type=service,timer,socket"], text=True)
    print("DE units:", " ".join(line.split()[0] for line in units.splitlines()
                               if line.startswith(("lastvn", "lastos", "xray", "nginx"))))
    for path in ("/usr/local/etc/xray/config.json", "/etc/lastvn-ws", "/var/www/lastvn/sub",
                 "/var/lib/lastos-limits/usage.db", "/etc/lastos-limits.json"):
        if Path(path).exists():
            print("DE existing:", path)


def routing(config):
    for outbound in config["outbounds"]:
        if outbound.get("tag") == "direct":
            opts = outbound.get("streamSettings", {}).get("sockopt", {})
            if opts.get("mark") == 51875:
                del opts["mark"]
            for rule in outbound.get("settings", {}).get("finalRules", []):
                if rule.get("action") == "block":
                    for ip in (DE, "2a0b:4140:4009::2"):
                        if ip not in rule["ip"]:
                            rule["ip"].append(ip)
    runpy.run_path(str(HERE / "activate-ru6.py"))["configure"](config, "nl", None)


def convert(root, host, tokens):
    directory = root / "usr/local/etc/xray"
    config = read_config(directory / "config.json")
    main = config["inbounds"][0]
    if main["streamSettings"]["network"] != "xhttp" or int(main["port"]) != 443:
        raise ValueError("Unexpected primary inbound")
    routing(config)
    gateway = root / "etc/lastos-limits-egress.json"
    if gateway.exists():
        cfg = read_config(gateway)
        routing(cfg)
        gateway.write_text(json.dumps(cfg))
    for inbound in config["inbounds"]:
        if inbound.get("listen") == NL:
            inbound["listen"] = DE
        stream = inbound.get("streamSettings", {})
        for cert in stream.get("tlsSettings", {}).get("certificates", []):
            cert.update(certificateFile=str(CERT / "fullchain.pem"), keyFile=str(CERT / "privkey.pem"))
    (directory / "config.json").write_text(json.dumps(config))
    env = directory / "lastvn.env"
    source, count = re.subn(r"(?m)^SERVER_IP=213\.108\.21\.54$", "SERVER_IP=" + DE, env.read_text())
    if count != 1:
        raise ValueError("Unexpected LastVN address")
    env.write_text(source)
    settings = root / "etc/lastos-transports.json"
    if settings.exists():
        data = read_config(settings)
        data["hostname"] = host
        data["tls_port"] = 19443
        settings.write_text(json.dumps(data))
    profiles = root / "var/www/lastvn/sub"
    policy = root / "etc/lastos-limits.json"
    limits = read_config(policy) if policy.exists() else {}
    records = []
    probe = None
    links = []
    for line in (directory / "lastvn.tokens").read_text().splitlines():
        if not line.strip():
            continue
        name, old = line.split()
        if not re.fullmatch("[a-f0-9]{32}", old):
            raise ValueError("Bad token")
        token = tokens.setdefault(old, secrets.token_hex(16))
        original = base64.b64decode((profiles / old).read_bytes()).decode().splitlines()
        url, = [urlsplit(item) for item in original if item.startswith("vless://")
                and urlsplit(item).hostname == NL and urlsplit(item).port == 443]
        if not any(c["id"] == url.username and c.get("email") == name for c in main["settings"]["clients"]):
            raise ValueError("Account mismatch")
        url = url._replace(netloc=f"{url.username}@{DE}:443")
        (profiles / token).write_bytes(base64.b64encode(url.geturl().encode()))
        (profiles / old).unlink()
        (profiles / (old + "-split")).unlink(missing_ok=True)
        records.append(f"{name} {token}\n")
        links.append(f"{name}\thttps://{host}:19443/sub/{token}\n")
        if not limits.get(name, {}).get("blocked"):
            probe = url
    if not probe:
        raise ValueError("No active accounts")
    (directory / "lastvn.tokens").write_text("".join(records))
    (root / "links.tsv").write_text("".join(links))
    print("DE candidates:", len(records), "limits:", len(limits))
    print("Inbound ports:", *[i.get("port") for i in config["inbounds"]])
    print("REALITY target local:", str(main["streamSettings"]["realitySettings"].get("target")).startswith("127."))
    return config, probe


@contextmanager
def local_xray(cfg):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    cfg["inbounds"][0].update(listen="127.0.0.1", port=port)
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json") as tmp:
        json.dump(cfg, tmp)
        tmp.flush()
        process = subprocess.Popen([XRAY, "run", "-c", tmp.name], stdout=subprocess.DEVNULL)
        try:
            for _ in range(60):
                if process.poll() is not None:
                    raise RuntimeError("Local Xray failed")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=.2):
                        break
                except OSError:
                    time.sleep(.1)
            else:
                raise TimeoutError("Local Xray")
            yield port
        finally:
            process.terminate()
            process.wait()


def probe_exit(config, url):
    server = deepcopy(config)
    server["inbounds"] = server["inbounds"][:1]
    for key in ("api", "metrics", "reverse"):
        server.pop(key, None)
    # The limits daemon is still on NL. Use a single ephemeral loopback identity.
    probe_id = str(uuid.uuid4())
    server["inbounds"][0]["settings"]["clients"] = [{"id": probe_id}]
    server["log"] = {"loglevel": "warning"}
    params = parse_qs(url.query)
    stream = {"network": "xhttp", "security": "reality",
              "realitySettings": {"serverName": params["sni"][0], "fingerprint": params["fp"][0],
                                  "publicKey": params["pbk"][0], "shortId": params["sid"][0]},
              "xhttpSettings": {"path": params["path"][0], "mode": params["mode"][0]}}
    with local_xray(server) as port:
        target = {"address": "127.0.0.1", "port": port, "users": [{"id": probe_id, "encryption": "none"}]}
        client = {"inbounds": [{"protocol": "socks"}], "outbounds": [
            {"protocol": "vless", "settings": {"vnext": [target]}, "streamSettings": stream}]}
        with local_xray(client) as proxy:
            result = subprocess.check_output(["curl", "-fsS", "--max-time", "15", "--noproxy", "",
                                              "--proxy", f"socks5h://127.0.0.1:{proxy}",
                                              "https://api4.ipify.org"], text=True).strip()
            if result != DE:
                raise ValueError("Unexpected exit IP")
            print("DE_XHTTP_LOCAL_OK", result)


def main():
    os.umask(0o077)
    if os.geteuid() or (DIRECT / "role").read_text().strip() != "de":
        raise SystemExit("Run on DE only")
    inventory()
    host = (DIRECT / "profile.tsv").read_text().split("\t")[0]
    if host != "92-243-74-67.sslip.io":
        raise SystemExit("Check DE TLS hostname")
    archive = max(Path("/root").glob("lastvn-stage.*/nl.tar.gz"), key=lambda f: f.stat().st_mtime)
    work = archive.parent
    print("Snapshot:", work.name)
    if not XRAY.exists():
        raise SystemExit("DE_XRAY_PATH_CHECK")
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        root = Path(tmp) / "candidate"
        root.mkdir()
        with tarfile.open(archive) as tar:
            for entry in tar:
                if entry.isfile() and entry.name.startswith(("./usr/local/", "./etc/", "./var/")):
                    tar.extract(entry, root, filter="data")
        keyfile = work / "candidate/tokens.json"
        tokens = read_config(keyfile) if keyfile.exists() else {}
        config, url = convert(root, host, tokens)
        result = subprocess.run([XRAY, "run", "-test", "-c", root / "usr/local/etc/xray/config.json"],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if result.returncode:
            print("DE_CONFIG_FAILED", result.stdout.splitlines()[-1][-160:])
            raise SystemExit(1)
        print("DE_CONFIG_OK")
        probe_exit(config, url)
        if keyfile.exists() and tokens != read_config(keyfile):
            raise SystemExit("Snapshot changed")
        if not (work / "candidate").exists():
            (root / "tokens.json").write_text(json.dumps(tokens))
            root.rename(work / "candidate")
        print("DE_STAGE_OK")


if __name__ == "__main__":
    main()
