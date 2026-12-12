"""One-time deployment from the retiring NL console. Keep existing DE URLs."""
import base64
import http.client
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import parse_qs, unquote, urlsplit

DE = "92.243.74.67"
RU = "193.233.250.22"
HOST = "92-243-74-67.sslip.io"
NOTICE = "Обратитесь в Telegram к @iuanvl | Администрация LastVN"
ROOT = Path(__file__).resolve().parent
UNIT = "lastvn-sub-upload"
SYSTEM = Path("/etc/systemd/system")
BACKUP = Path("/root/lastvn-retirement")
TOKEN_FILE = Path("/usr/local/etc/xray/lastvn.tokens")


def run(*args, **kw):
    return subprocess.run(args, check=True, **kw)


def put(path, content, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(content.encode() if isinstance(content, str) else content)
        os.fchmod(f.fileno(), mode)
    os.replace(f.name, path)


def save(path):
    dest = BACKUP / path.relative_to("/")
    if not dest.exists() and path.is_file():
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, dest)


def retire(*units):
    for name in units:
        state = subprocess.run(["systemctl", "show", "-p", "LoadState", "--value", name],
                               capture_output=True, text=True).stdout.strip()
        if state not in {"loaded", "not-found", "masked"}:
            raise RuntimeError("Cannot determine unit state: " + name)
        if state == "loaded":
            run("systemctl", "disable", "--now", "--quiet", name)
            if subprocess.call(["systemctl", "is-active", "--quiet", name]) == 0:
                raise RuntimeError("Still running: " + name)


def relay():
    paths = [SYSTEM / f"{UNIT}.{ext}" for ext in ("socket", "service")]
    previous = {p: p.read_bytes() if p.exists() else None for p in paths}
    was_active = subprocess.call(["systemctl", "is-active", "--quiet", UNIT + ".socket"]) == 0
    try:
        configure_relay()
    except BaseException:
        for path, data in previous.items():
            if data is None:
                path.unlink(missing_ok=True)
            else:
                put(path, data, 0o644)
        run("systemctl", "daemon-reload")
        if was_active:
            run("systemctl", "restart", UNIT + ".socket")
        raise


def configure_relay():
    with socket.create_connection(("fd42:4c56:72::3", 443), timeout=6):
        pass
    proxy = next(p for p in ("/usr/lib/systemd/systemd-socket-proxyd",
                              "/lib/systemd/systemd-socket-proxyd") if Path(p).is_file())
    for ext in ("socket", "service"):
        save(SYSTEM / f"{UNIT}.{ext}")
    put(SYSTEM / f"{UNIT}.socket", f"""[Unit]
Description=LastVN RU split listener
After=network-online.target
[Socket]
ListenStream={RU}:19444
[Install]
WantedBy=sockets.target
""", 0o644)
    put(SYSTEM / f"{UNIT}.service", f"""[Unit]
Description=LastVN RU to DE XHTTP
After=wg-quick@lv-ru6.service
[Service]
ExecStart={proxy} [fd42:4c56:72::3]:443
DynamicUser=yes
NoNewPrivileges=yes
""", 0o644)
    run("systemctl", "daemon-reload")
    run("systemctl", "stop", UNIT + ".socket")
    run("systemctl", "stop", UNIT + ".service")
    run("systemctl", "enable", "--now", "--quiet", UNIT + ".socket")
    print("RU_DE_RELAY_OK")


def validate(lines):
    if len(lines) != 5:
        raise ValueError("Expected five profiles")
    for line, network, up, down in zip(lines, ["ws","tcp","grpc","xhttp","xhttp"],
                                      [HOST,DE,HOST,DE,RU], [None,None,None,RU,DE]):
        url = urlsplit(line)
        query = parse_qs(url.query)
        if url.hostname != up or query["type"] != [network] or "🇳🇱" in unquote(line):
            raise ValueError("Wrong profile endpoint")
        if down:
            target = json.loads(query["extra"][0])["downloadSettings"]
            if target["address"] != down or target["port"] != (443 if down == DE else 19444):
                raise ValueError("Wrong download endpoint")


def test_split(link):
    url = urlsplit(link)
    q = {k:v[0] for k,v in parse_qs(url.query).items()}
    reality = {"serverName": q["sni"], "publicKey": q["pbk"], "fingerprint": q["fp"], "shortId": q["sid"]}
    settings = {"path":q["path"], "mode":q["mode"], "extra":json.loads(q["extra"])}
    stream = {"network":"xhttp","security":"reality","realitySettings":reality,"xhttpSettings":settings}
    target = {"address":url.hostname,"port":url.port,"users":[{"id":url.username,"encryption":"none"}]}
    client = {"inbounds":[{"protocol":"socks"}], "outbounds":[{"protocol":"vless",
              "settings":{"vnext":[target]}, "streamSettings":stream}]}
    local = runpy.run_path(str(ROOT / "stage-de.py"))["local_xray"]
    with local(client) as port:
        result = subprocess.check_output(["curl","-fsS","--max-time","20","--noproxy","",
            "--proxy",f"socks5h://127.0.0.1:{port}","https://api4.ipify.org"], text=True)
        if result.strip() != DE:
            raise RuntimeError("Unexpected split exit")
    print("SPLIT_OK", unquote(url.fragment))


def publish():
    target = Path("/usr/local/sbin/lastos-subscriptions")
    flag = Path("/etc/lastvn-de-splits")
    original, enabled = target.read_bytes(), flag.exists()
    save(target)
    tokens = TOKEN_FILE.read_bytes()
    try:
        put(target, (ROOT / "lastos-subscriptions.py").read_bytes(), 0o755)
        put(flag,"1\n")
        sub = runpy.run_path(str(target))
        settings = json.loads(sub["TRANSPORTS"].read_bytes())
        policy = json.loads(sub["POLICY"].read_bytes()) if sub["POLICY"].exists() else {}
        profiles = {}
        probe = None
        for line in tokens.decode().splitlines():
            if not line.strip():
                continue
            name, token = line.split()
            if not re.fullmatch("[a-f0-9]{32}", token):
                raise ValueError("Invalid token")
            data = (sub["PROFILES"] / token).read_bytes().strip()
            links = sub["decoded_profiles"](sub["branded_profile"](data, None, settings, token))
            extras = sub["EXTERNAL"]
            if extras.is_file() and links[5:] != extras.read_text().splitlines():
                raise RuntimeError("External profile mismatch")
            validate(links[:5] if extras.is_file() else links)
            profiles[token] = links
            limits = policy.get(name, {})
            if not limits.get("blocked") and (probe is None or not limits.get("quota")):
                probe = links
        if not probe:
            raise RuntimeError("No active account")
        for link in probe[3:5]:
            test_split(link)
        run("systemctl","restart","lastvn-subscription")
        time.sleep(1)
        for token, expected in profiles.items():
            conn = http.client.HTTPSConnection(HOST,19443,timeout=8)
            try:
                conn.request("GET","/sub/"+token,headers={"Accept":"text/plain"})
                res = conn.getresponse()
                lines = [s for s in res.read().decode().splitlines() if s and not s.startswith("#")]
                if res.status != 200 or lines != expected:
                    raise RuntimeError("DE subscription verification failed")
            finally:
                conn.close()
        if tokens != TOKEN_FILE.read_bytes():
            raise RuntimeError("DE accounts changed")
        print("DE_PROFILES_OK",len(profiles))
    except BaseException:
        put(target,original,0o755)
        if not enabled:
            flag.unlink(missing_ok=True)
        run("systemctl","restart","lastvn-subscription")
        raise
    retire("lastvn-sub-de.socket","lastvn-sub-de.service","lastvn-de-repair.service","wg-quick@lv-de.service")
    run("systemctl","is-active","--quiet","lastvn-ru6-ws.service")


def remove_nl_peer():
    conf = Path("/etc/wireguard/lv-ru6.conf")
    site = Path("/etc/nginx/conf.d/lastvn-direct-ws.conf")
    parts = conf.read_text().split("[Peer]")
    keep = [part for part in parts[1:] if "fd42:4c56:72::2/128" not in part]
    if len(keep) != 1 or "fd42:4c56:72::3/128" not in keep[0]:
        raise RuntimeError("Check RU peers")
    save(conf)
    save(site)
    put(conf, "[Peer]".join([parts[0], *keep]))
    put(site, site.read_text().replace("allow 2a0b:4140:8dd6::2;", ""), 0o600)
    run("nginx","-t")
    run("systemctl","reload","nginx")
    for row in subprocess.check_output(["wg","show","lv-ru6","allowed-ips"], text=True).splitlines():
        if "fd42:4c56:72::2/128" in row.split():
            run("wg","set","lv-ru6","peer",row.split()[0],"remove")
    retire("lastvn-ru-upload.socket","lastvn-ru-upload.service","lastvn-ws.service",
           "lastvn-ru-egress.service","lastvn-ru-relay.service","wg-quick@lv-ru.service")


def notice():
    nginx = Path("/etc/nginx/conf.d")
    before = {}
    announce = base64.b64encode(NOTICE.encode()).decode()
    response = f"""
    # LastVN retired
    default_type text/plain;
    charset utf-8;
    access_log off;
    add_header Cache-Control "no-store" always;
    add_header announce "base64:{announce}" always;
    return 200 "{NOTICE}";
"""
    profile = Path("/etc/lastvn-ws/profile.tsv").read_text().split("\t")
    try:
        for path in nginx.glob("lastvn*.conf"):
            text = path.read_text()
            if "# LastVN retired" in text:
                continue
            def replace(match):
                directives = re.findall(r"(?m)^[ \t]*(?:listen|server_name|ssl_certificate|ssl_certificate_key)\s+[^;]+;", match[0])
                if not directives:
                    raise ValueError("Unknown NL server block")
                return "server {\n" + "\n".join(directives) + response + "}"
            updated = re.sub(r"(?ms)^server\s*\{.*?^\}", replace, text)
            if updated != text:
                save(path)
                before[path] = text
                put(path,updated)
        run("nginx","-t")
        run("systemctl","reload","nginx")
        time.sleep(1)
        conn = http.client.HTTPSConnection(profile[0],int(profile[1]),timeout=8)
        conn.request("GET","/sub/"+"0"*32)
        result = conn.getresponse()
        if result.status != 200 or result.read().decode() != NOTICE:
            raise RuntimeError("NL notice failed")
        conn.close()
    except BaseException:
        for path,text in before.items():
            put(path,text)
        run("systemctl","reload","nginx")
        raise
    print("NL_NOTICE_OK")


def remote(host, action):
    command = f"""set -eu
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
tar -xz -C "$d"
flock -w 30 /run/lock/lastos-admin.lock python3 -u "$d/finish-de.py" {action}"""
    payload = subprocess.check_output(["tar","-cz","-C",ROOT,"finish-de.py","stage-de.py",
                                       "-C",ROOT.parent,"lastos-subscriptions.py"])
    run("ssh","-oBatchMode=yes","-oStrictHostKeyChecking=yes","-oConnectTimeout=8",
        "root@"+host,command,input=payload)


def main():
    os.umask(0o077)
    BACKUP.mkdir(mode=0o700, exist_ok=True)
    action = sys.argv[1] if len(sys.argv)>1 else "nl"
    ip = {"nl":"213.108.21.54","relay":RU,"publish":DE,"remove":RU}[action]
    if " "+ip+"/" not in subprocess.check_output(["ip","-o","-4","addr"],text=True):
        raise SystemExit("Wrong host")
    if action != "nl":
        {"relay":relay,"publish":publish,"remove":remove_nl_peer}[action]()
        return
    if not Path("/etc/lastvn-ws/profile.tsv").is_file():
        raise SystemExit("Check NL site")
    run("ssh","-oBatchMode=yes","-oStrictHostKeyChecking=yes","-oConnectTimeout=8",
        "root@"+DE, "test -f /root/lastvn-de.done && test -s /etc/lastos-transports.json && systemctl is-active --quiet lastvn-subscription")
    remote(RU,"relay")
    remote(DE,"publish")
    notice()
    retire("lastvn-central-ws.timer","lastvn-central-ws.service","lastvn-mail-routes.path",
           "lastvn-mail.service","lastvn-monitor.service","lastvn-subscription.service",
           "lastvn-ru-upload.service","lastvn-ws.service","xray.service","lastos-limits.service","lastvn-ru6-ws.service",
           "lastvn-de-repair.service","wg-quick@lv-ru6.service","wg-quick@lv-ru.service",
           "wg-quick@lv-de.service","mtg.service","mtproxy-2053.service")
    remote(RU,"remove")
    print("NL_RETIRED_OK")


if __name__ == "__main__":
    main()
