#!/usr/bin/env python3
"""Synchronize central subscription accounts with the two direct WSS listeners."""
import fcntl
import json
import os
from pathlib import Path
import runpy
import shlex
import subprocess
import sys
import tempfile
from urllib.parse import quote, urlencode
from uuid import UUID

NODES = {"de": "92.243.74.67", "ru": "193.233.250.22"}
STATE = Path("/var/lib/lastvn-central-ws")


def atomic(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data)
        tmp = Path(f.name)
    os.replace(tmp, path)


def receive(users, role):
    directory = Path("/etc/lastvn-direct-ws")
    if (directory / "role").read_text().strip() != role:
        raise ValueError("Wrong remote role")
    host, port, local_id, path = (directory / "profile.tsv").read_text().strip().split("\t")
    config = directory / "config.json"
    old = config.read_bytes()
    cfg = json.loads(old)
    clients = [{"id": uid} for uid in sorted({str(UUID(u)) for u in [local_id, *users]})]
    inbound, = cfg["inbounds"]
    if inbound["settings"]["clients"] != clients:
        inbound["settings"]["clients"] = clients
        data = json.dumps(cfg).encode()
        with tempfile.NamedTemporaryFile(dir=directory, suffix=".json") as f:
            f.write(data)
            f.flush()
            binary = "/usr/local/bin/xray"
            if not Path(binary).exists():
                binary = "/usr/local/lib/lastvn-direct/xray"
                os.environ["XRAY_LOCATION_ASSET"] = "/usr/local/lib/lastvn-direct"
            subprocess.run([binary, "run", "-test", "-c", f.name], stdout=sys.stderr, check=True)
        atomic(config, data)
        try:
            subprocess.run(["systemctl", "restart", "lastvn-direct-ws"], check=True)
        except Exception:
            atomic(config, old)
            subprocess.run(["systemctl", "restart", "lastvn-direct-ws"])
            raise
    subprocess.run(["systemctl", "is-active", "--quiet", "lastvn-direct-ws"], check=True)
    return [host, int(port), path]


def sync(*, central_de=False):
    sub = runpy.run_path("/usr/local/sbin/lastos-subscriptions")
    policy = json.loads(sub["POLICY"].read_text()) if sub["POLICY"].exists() else {}
    accounts = {}
    for entry in sub["TOKENS"].read_text().splitlines():
        if not entry.strip():
            continue
        nick, token = entry.split()
        limit = policy.get(nick, {})
        if any(limit.get(k) for k in ("blocked", "mbps", "quota")):
            continue
        profile = sub["PROFILES"] / token
        if profile.is_file():
            accounts[token] = str(UUID(sub["direct_profile"](profile.read_bytes().strip()).username))
    STATE.mkdir(mode=0o700, exist_ok=True)
    failure = False
    for role, address in NODES.items():
        remote = shlex.join(["python3", "-c", Path(__file__).read_text(), "receive", role])
        try:
            users = sorted(set(accounts.values()))
            if central_de and role == "de":
                with open("/run/lastvn-direct-ws.lock", "a") as lock:
                    fcntl.flock(lock, fcntl.LOCK_EX)
                    host, port, path = receive(users, role)
            else:
                ssh = ["ssh", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oConnectTimeout=5"]
                if central_de:
                    ssh.extend(["-oIdentitiesOnly=yes", "-i", "/root/.ssh/lastvn_ru",
                                "-oUserKnownHostsFile=/root/.ssh/lastvn_ru.hosts"])
                    remote = "sync"
                result = subprocess.run([*ssh, f"root@{address}", remote],
                                        input=json.dumps(users), capture_output=True,
                                        timeout=35, text=True, check=True)
                host, port, path = json.loads(result.stdout)
            query = urlencode(dict(encryption="none", security="tls", type="ws", host=host, sni=host, path=path))
            label = quote("LastVN | " + {"de":"🇩🇪", "ru":"🇷🇺"}[role] + " WebSocket ⚡")
            links = {token: f"vless://{uid}@{host}:{port}?{query}#{label}" for token, uid in accounts.items()}
            atomic(STATE / (role + ".json"), json.dumps(links).encode())
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            print(f"{role}: ошибка синхронизации ({type(error).__name__})", file=sys.stderr)
            failure = True
    return int(failure)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "receive" and sys.argv[2] in NODES:
        with open("/run/lastvn-direct-ws.lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            print(json.dumps(receive(json.load(sys.stdin), sys.argv[2])))
    elif sys.argv[1:] == ["--central-de"]:
        sys.exit(sync(central_de=True))
    elif len(sys.argv) == 1:
        sys.exit(sync())
    else:
        sys.exit(2)
