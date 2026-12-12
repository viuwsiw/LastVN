"""Install a fresh NL snapshot on the existing German direct node."""
import grp
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile
import time
import socket

BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
BACKUP = BASE / "before"
STAGE = runpy.run_path(str(BASE / "stage-de.py"))
HOST = "92-243-74-67.sslip.io"
ACTIVE = set((BASE / "active").read_text().splitlines())
BUSY = Path("/root/lastvn-de.busy")
DONE = Path("/root/lastvn-de.done")
SYSTEM = "/etc/systemd/system/"
installed = []
started = []
enabled = []


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def active(unit):
    return subprocess.call(["systemctl", "is-active", "--quiet", unit]) == 0


def source(path):
    return DATA / path.lstrip("/")


def write(path, data, mode=0o600):
    path = Path(path)
    if path.is_symlink() or path in installed:
        raise RuntimeError(f"Unexpected destination {path.name}")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    if path.exists():
        saved = BACKUP / path.relative_to("/")
        saved.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, saved)
        os.chown(saved, path.stat().st_uid, path.stat().st_gid)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(data.encode() if isinstance(data, str) else data)
        os.fchmod(tmp.fileno(), mode)
    installed.append(path)
    os.replace(tmp.name, path)


def copy(path, mode=0o600):
    src = source(path)
    if src.is_symlink() or not src.is_file():
        raise ValueError(f"Missing regular file {path}")
    write(path, src.read_bytes(), mode)


def unit(name, text=None):
    if active(name):
        raise RuntimeError("DE already running " + name)
    if text is None:
        text = source(SYSTEM + name).read_text()
    write(SYSTEM + name, text, 0o644)


def start(name):
    if subprocess.call(["systemctl", "is-enabled", "--quiet", name]) != 0:
        enabled.append(name)
        run("systemctl", "enable", "--quiet", name)
    started.append(name)
    run("systemctl", "start", name)
    run("systemctl", "is-active", "--quiet", name)


def rollback():
    for name in reversed(started):
        run("systemctl", "stop", name)
    for name in enabled:
        run("systemctl", "disable", "--quiet", name)
    for path in reversed(installed):
        saved = BACKUP / path.relative_to("/")
        if saved.exists():
            os.replace(saved, path)
        else:
            path.unlink(missing_ok=True)
    run("systemctl", "daemon-reload")
    run("nginx", "-t")
    run("systemctl", "reload", "nginx")
    for name in ("lastos-limits", "lastvn-mail"):
        state = Path("/var/lib") / name
        private = Path("/var/lib/private") / name
        if state.is_symlink() and state.resolve() == private:
            state.unlink()
        for folder in (state, private):
            if folder.is_dir():
                shutil.move(str(folder), str(BASE / (name + "-failed-" + folder.parent.name)))
    sub = Path("/var/www/lastvn/sub")
    if sub.is_dir() and not any(sub.iterdir()):
        sub.rmdir()
    BUSY.unlink()
    print("DE_ROLLBACK_OK")


def preflight():
    if DONE.exists() or BUSY.exists() or STAGE["DIRECT"].joinpath("role").read_text().strip() != "de":
        raise RuntimeError("Check DE role or previous migration")
    for path in ("/root/lastvn-de-links.tsv", "/usr/local/etc/xray/lastvn.tokens", "/var/www/lastvn/sub",
                 "/var/lib/lastos-limits", "/var/lib/private/lastos-limits",
                 "/var/lib/lastvn-mail", "/var/lib/private/lastvn-mail"):
        if os.path.lexists(path):
            raise RuntimeError("Existing DE state: " + path)
    for name in ("xray", "lastvn-subscription", "lastos-limits", "lastvn-central-ws.timer", "lastvn-mail"):
        if active(name):
            raise RuntimeError("Existing DE service: " + name)
    run("ssh", "-oBatchMode=yes", "-oConnectTimeout=8", "-oIdentitiesOnly=yes",
        "-i", "/root/.ssh/lastvn_ru", "-oStrictHostKeyChecking=yes",
        "-oUserKnownHostsFile=/root/.ssh/lastvn_ru.hosts", "root@193.233.250.22", "check")
    for family, expected in [(4, "193.233.250.22"), (6, "2a14:a084:20ad::2")]:
        result = subprocess.check_output(["curl", "-fsS", "--noproxy", "", "--max-time", "12",
            "--retry", "2", "--proxy", "socks5h://[fd42:4c56:72::1]:11086",
            f"https://api{family}.ipify.org"], text=True).strip()
        if result != expected:
            raise RuntimeError(f"DE to RU IPv{family} failed")
    print("DE_RU_DUAL_OK")
    if not shutil.which("jq") or subprocess.call(["/usr/bin/python3", "-c", "import qrcode"],
                                                stderr=subprocess.DEVNULL):
        run("apt-get", "update", "-qq")
        run("apt-get", "install", "-y", "--no-install-recommends", "jq", "python3-qrcode",
            env={**os.environ, "DEBIAN_FRONTEND":"noninteractive"})
    run("nginx", "-t")


def install_files():
    profile = source("/etc/lastvn-ws/profile.tsv").read_text().strip().split("\t")
    old_host, port, user, path = profile
    if not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise ValueError("Unexpected subscription port")
    write("/etc/lastvn-ws/profile.tsv", f"{HOST}\t19443\t{user}\t{path}\n")
    nginx = "/etc/nginx/conf.d/lastvn-ws.conf"
    site = source(nginx).read_text().replace(old_host, HOST)
    site, matched = re.subn(rf"(?m)^(\s*listen\s+(?:\[::\]:)?){port}(?=\s+ssl)", r"\g<1>19443", site)
    if not matched:
        raise RuntimeError("Cannot map NL HTTPS listener to DE")
    site = re.sub(r"(?m)^(\s*ssl_certificate\s+)[^;]+;", r"\g<1>/etc/letsencrypt/live/lastvn-direct-ws/fullchain.pem;", site)
    site = re.sub(r"(?m)^(\s*ssl_certificate_key\s+)[^;]+;", r"\g<1>/etc/letsencrypt/live/lastvn-direct-ws/privkey.pem;", site)
    site = re.sub(r"(?m)^\s*http2 on;\s*$", "", site)
    site = re.sub(r"(?m)^(\s*listen [^;]+ ssl);", r"\1 http2;", site)
    if "unix:/run/lastvn-subscription/http.sock" not in site:
        raise RuntimeError("Unexpected subscription location")
    write(nginx, site, 0o600)
    config, url = STAGE["convert"](DATA, HOST, {})
    env = source("/usr/local/etc/xray/lastvn.env")
    env.write_text(re.sub(r"(?m)^SPLIT_.*\n?", "", env.read_text()))
    for file in ("lastvn.env", "lastvn.tokens", "config.json"):
        copy("/usr/local/etc/xray/" + file)
    for token in (line.split()[1] for line in source("/usr/local/etc/xray/lastvn.tokens").read_text().splitlines() if line.strip()):
        copy("/var/www/lastvn/sub/" + token)
    for file in ("landing.html", "index.html", "logo.png"):
        target = "/var/www/lastvn/" + file
        if source(target).is_file():
            copy(target, 0o644)
    for item in [*DATA.glob("etc/lastos*"), *DATA.glob("etc/lastvn-mail*")]:
        if item.is_file():
            copy("/etc/" + item.name)
    for item in DATA.glob("usr/local/sbin/last*"):
        if item.is_file() and (item.name.startswith("lastos") or item.name in
                ("lastvn", "lastvn-mail", "lastvn_channels.py", "lastvn_aeza_split.py")):
            if item.name == "lastos-admin":
                admin = item.read_text().replace("%F0%9F%87%B3%F0%9F%87%B1", "%F0%9F%87%A9%F0%9F%87%AA")
                write("/usr/local/sbin/lastos-admin", admin, 0o755)
            elif item.name != "lastos-subscriptions":
                copy("/usr/local/sbin/" + item.name, 0o755)
    for command in ("lastos", "lastvn", "lastos-admin", "lastos-limits"):
        if not os.access("/usr/local/sbin/" + command, os.X_OK):
            raise RuntimeError("Missing command " + command)
    for name in ("lastos", "lastos-admin", "lastos-limits"):
        file = Path("/usr/local/sbin") / name
        compile(file.read_bytes(), str(file), "exec")
    run("bash", "-n", "/usr/local/sbin/lastvn")
    write("/etc/lastvn-central-de", "1\n")
    write("/usr/local/sbin/lastos-subscriptions", (BASE / "lastos-subscriptions.py").read_bytes(), 0o755)
    write("/usr/local/sbin/lastvn-central-ws", (BASE / "central-ws.py").read_bytes(), 0o755)
    if source("/etc/profile.d/lastos-vnc.sh").exists():
        copy("/etc/profile.d/lastos-vnc.sh", 0o644)
    if not Path("/usr/local/bin/xray").exists():
        write("/usr/local/bin/xray", STAGE["XRAY"].read_bytes(), 0o755)
    for asset in ("geoip.dat", "geosite.dat"):
        target = "/usr/local/share/xray/" + asset
        other = Path("/usr/local/lib/lastvn-direct") / asset
        if not Path(target).exists() and other.is_file():
            write(target, other.read_bytes(), 0o644)
    run("/usr/local/bin/xray", "run", "-test", "-c", "/usr/local/etc/xray/config.json")
    return config, url


def install_ws():
    # NL also used this unit name for the old lv-ru tunnel. Only the local
    # VLESS listener belongs here. The DE to RU transport has its own unit.
    path = "/etc/lastvn-ws/config.json"
    cfg = json.loads(source(path).read_bytes())
    host, port, user, route = Path("/etc/lastvn-ws/profile.tsv").read_text().strip().split("\t")
    listener, = [item for item in cfg["inbounds"]
                 if item.get("protocol") == "vless" and
                 item.get("streamSettings", {}).get("network") == "ws"]
    if not any(client.get("id") == user for client in listener["settings"]["clients"]):
        raise ValueError("WS profile id differs from listener")
    listener["listen"] = "127.0.0.1"
    backend = int(listener["port"])
    site = Path("/etc/nginx/conf.d/lastvn-ws.conf").read_text()
    if f"proxy_pass http://127.0.0.1:{backend};" not in site:
        raise ValueError("Missing WS backend in nginx")
    write(path, json.dumps(cfg))
    run("/usr/local/bin/xray", "run", "-test", "-c", path)
    unit("lastvn-ws.service", """[Unit]
Description=LastVN DE local WebSocket listener
After=network.target
[Service]
Type=exec
DynamicUser=yes
LoadCredential=config.json:/etc/lastvn-ws/config.json
Environment=XRAY_LOCATION_ASSET=/usr/local/share/xray
ExecStart=/usr/local/bin/xray run -c %d/config.json
Restart=on-failure
RestartSec=2
[Install]
WantedBy=multi-user.target
""")


def verify_ws():
    import http.client
    import base64
    import hashlib
    host, port, _, route = Path("/etc/lastvn-ws/profile.tsv").read_text().strip().split("\t")
    key = base64.b64encode(os.urandom(16)).decode()
    expected = hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
    conn = http.client.HTTPSConnection(host, int(port), timeout=8)
    try:
        conn.request("GET", route, headers={"Upgrade": "websocket", "Connection": "Upgrade",
                     "Sec-WebSocket-Key": key, "Sec-WebSocket-Version": "13"})
        response = conn.getresponse()
        if response.status != 101 or response.getheader("Sec-WebSocket-Accept") != base64.b64encode(expected).decode():
            raise RuntimeError(f"DE WS handshake failed: HTTP {response.status}")
    finally:
        conn.close()
    print("DE_WS_TLS_OK")


def services():
    # systemd copies protected config into the service credential directory.
    unit("xray.service", """[Unit]
Description=LastVN DE Xray
After=network-online.target lastos-limits.service wg-quick@lv-ru6.service
[Service]
DynamicUser=yes
AmbientCapabilities=CAP_NET_BIND_SERVICE
LoadCredential=config.json:/usr/local/etc/xray/config.json
SupplementaryGroups=lastvn-certs
Environment=XRAY_LOCATION_ASSET=/usr/local/share/xray
ExecStart=/usr/local/bin/xray run -c %d/config.json
Restart=on-failure
LimitNOFILE=1048576
[Install]
WantedBy=multi-user.target
""")
    write(SYSTEM + "xray.service.d/zz-lastvn-de.conf",
          "[Service]\nExecStart=\nExecStart=/usr/local/bin/xray run -c %d/config.json\n", 0o644)
    try:
        grp.getgrnam("lastvn-certs")
    except KeyError:
        run("groupadd", "--system", "lastvn-certs")
    sub = runpy.run_path("/usr/local/sbin/lastos-subscriptions")
    sub["sync_certificate"]()
    config = Path("/usr/local/etc/xray/config.json")
    data = json.loads(config.read_bytes())
    for item in data["inbounds"]:
        for cert in item.get("streamSettings", {}).get("tlsSettings", {}).get("certificates", []):
            cert.update(certificateFile="/etc/lastvn-transports/tls.crt", keyFile="/etc/lastvn-transports/tls.key")
    config.write_text(json.dumps(data))
    write("/etc/letsencrypt/renewal-hooks/deploy/lastvn-de", """#!/bin/sh
set -e
if [ "$RENEWED_LINEAGE" = /etc/letsencrypt/live/lastvn-direct-ws ]; then
    /usr/local/sbin/lastos-subscriptions refresh-cert
    systemctl try-restart xray
    systemctl reload nginx
fi
""", 0o755)
    install_ws()
    unit("lastvn-subscription.service")
    unit("lastvn-central-ws.timer")
    sync = source(SYSTEM + "lastvn-central-ws.service").read_text()
    sync = sync.replace("from NL", "from DE").replace("ExecStart=/usr/local/sbin/lastvn-central-ws\n",
                                                       "ExecStart=/usr/local/sbin/lastvn-central-ws --central-de\n")
    if "--central-de" not in sync:
        raise ValueError("Check central sync unit")
    unit("lastvn-central-ws.service", sync)
    order = []
    if "lastos-limits.service" in ACTIVE or source("/etc/lastos-limits-live").exists():
        unit("lastos-limits.service")
        order.append("lastos-limits.service")
    order.extend(["xray.service", "lastvn-ws.service", "lastvn-subscription.service"])
    if "lastvn-monitor.service" in ACTIVE:
        unit("lastvn-monitor.service")
        order.append("lastvn-monitor.service")
    if "lastvn-mail.service" in ACTIVE:
        try:
            grp.getgrnam("lastvn-mail-read")
        except KeyError:
            run("groupadd", "--system", "lastvn-mail-read")
        copy("/etc/lastvn-mail/smtp.json")
        for name in ("lastvn-mail.service", "lastvn-mail-routes.path", "lastvn-mail-routes.service"):
            unit(name)
    for name, db in (("lastos-limits","usage.db"), ("lastvn-mail","pending.sqlite")):
        old = source(f"/var/lib/{name}/{db}")
        if old.exists():
            target = Path("/var/lib/private") / name
            target.mkdir(mode=0o700, parents=True)
            write(target / db, old.read_bytes())
    run("systemctl", "daemon-reload")
    run("nginx", "-t")
    for name in order:
        start(name)
    run("systemctl", "reload", "nginx")
    time.sleep(2)
    for name in order:
        run("systemctl", "is-active", "--quiet", name)
    for inbound in data["inbounds"]:
        if inbound.get("protocol") == "vless" and inbound.get("streamSettings", {}).get("network") != "hysteria":
            address = inbound.get("listen", "::")
            if address in ("::", "0.0.0.0"):
                address = "127.0.0.1"
            with socket.create_connection((address, int(inbound["port"])), timeout=3):
                pass
    if "lastos-limits.service" in order:
        if not Path("/run/lastos-limits/control.sock").is_socket():
            raise RuntimeError("DE limits not ready")
        with socket.create_connection(("127.0.0.1", 16099), timeout=3):
            pass
    verify_ws()
    run("systemctl", "start", "lastvn-central-ws.service")


def main():
    os.umask(0o022)
    preflight()
    if not source("/etc/lastvn-ws/profile.tsv").is_file():
        raise RuntimeError("NL WS profile missing")
    BUSY.write_text(str(BASE))
    try:
        cfg, url = install_files()
        services()
        STAGE["probe_exit"](cfg, url)
        runpy.run_path(str(BASE / "export-de.py"))["export"]()
        installed.append(Path("/root/lastvn-de-links.tsv"))
        start("lastvn-central-ws.timer")
        if "lastvn-mail.service" in ACTIVE:
            start("lastvn-mail.service")
            start("lastvn-mail-routes.path")
        BUSY.rename(DONE)
    except BaseException:
        for name in started:
            if not active(name):
                subprocess.run(["systemctl", "show", name, "-p", "Id", "-p", "Result",
                                "-p", "ExecMainStatus", "-p", "NRestarts"])
        rollback()
        raise


if __name__ == "__main__":
    main()
