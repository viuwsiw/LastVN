"""Switch RU-bound traffic only after both WSS/WireGuard paths pass the exit tests."""
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

RU = "fd42:4c56:72::1"
STATE = Path("/etc/lastvn-ru6")


def replace(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data)
        st = path.stat()
        os.fchmod(f.fileno(), st.st_mode & 0o777)
        os.fchown(f.fileno(), st.st_uid, st.st_gid)
    os.replace(f.name, path)


def configure(cfg, role, sites):
    if role == "nl":
        out, = (o for o in cfg["outbounds"] if o.get("tag") == "ru-v4")
        dest, = out["settings"].get("servers", [out["settings"]])
        if out["protocol"] != "socks" or (dest["address"], dest["port"]) not in (
                ("10.203.47.1", 11080), (RU, 11086)):
            raise ValueError("Unexpected NL RU egress")
        dest.update(address=RU, port=11086)
    else:
        expected = {"tag":"ru-dual", "protocol":"socks", "settings":{"address":RU,"port":11086}}
        outs = [o for o in cfg["outbounds"] if o.get("tag") == "ru-dual"]
        legacy = dict(expected, settings={"servers":[expected["settings"]]})
        if outs and outs not in ([expected], [legacy]):
            raise ValueError("Existing ru-dual differs")
        if not outs:
            cfg["outbounds"].append(expected)
        excluded = set(sites["local"] + sites["diagnostics"] + sites["additionalNL"] + sites["ProxySites"])
        domains = [d for d in sites["DirectSites"] if d not in excluded]
        rules = cfg["routing"]["rules"]
        if any(r.get("outboundTag") not in ("block", "ru-dual", "direct") for r in rules):
            raise ValueError("Unexpected DE routing policy")
        rules[:] = [r for r in rules if r.get("outboundTag") != "ru-dual"]
        rules.extend([{"type":"field","domain":domains,"outboundTag":"ru-dual"},
                      {"type":"field","ip":["geoip:ru"],"outboundTag":"ru-dual"}])


def apply(role):
    if role == "de":
        targets = [(Path("/etc/lastvn-direct-ws/config.json"), "lastvn-direct-ws")]
    elif role == "nl":
        targets = [(Path("/usr/local/etc/xray/config.json"), "xray")]
        gateway = Path("/etc/lastos-limits-egress.json")
        if gateway.exists():
            targets.append((gateway, "lastos-limits"))
    else:
        raise ValueError(role)
    binary = Path("/usr/local/bin/xray")
    if not binary.exists():
        binary = Path("/usr/local/lib/lastvn-direct/xray")
        os.environ["XRAY_LOCATION_ASSET"] = str(binary.parent)
    sites = json.loads(Path(__file__).with_name("sites.json").read_text())
    changes = []
    for path, unit in targets:
        old = path.read_bytes()
        cfg = json.loads(old)
        configure(cfg, role, sites)
        if cfg == json.loads(old):
            continue
        data = json.dumps(cfg, indent=2).encode()
        with tempfile.NamedTemporaryFile(suffix=".json") as f:
            f.write(data)
            f.flush()
            subprocess.run([binary, "run", "-test", "-c", f.name], check=True)
        changes.append((path, unit, old, data))
    active = [unit for _, unit, _, _ in changes if subprocess.run(
        ["systemctl", "is-active", "--quiet", unit]).returncode == 0]
    try:
        for path, _, old, data in changes:
            backup = STATE / (path.name + ".before")
            if not backup.exists():
                backup.write_bytes(old)
            replace(path, data)
        for unit in active:
            subprocess.run(["systemctl", "restart", unit], check=True)
            subprocess.run(["systemctl", "is-active", "--quiet", unit], check=True)
    except BaseException:
        for path, _, old, _ in changes:
            replace(path, old)
        for unit in active:
            subprocess.run(["systemctl", "restart", unit])
        raise


if __name__ == "__main__":
    role = sys.argv[1]
    lock = "/run/lastvn-direct-ws.lock" if role == "de" else "/run/lock/lastos-admin.lock"
    with open(lock, "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        apply(role)
