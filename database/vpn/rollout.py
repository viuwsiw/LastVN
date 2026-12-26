"""Staged LastOS inspection and optional fast-path-only upgrade. No SQL writes."""
import argparse
import json
import os
from pathlib import Path
import stat
import subprocess as sp
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import de_meter_audit as audit
import de_meter_stage as stage
import patch

BIN = Path("/usr/local/sbin/lastos-limits")
BACK = Path("/root/lastvn-meter-before-fast")
UNIT = "lastos-limits"


def need(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def read(*cmd):
    try:
        return sp.check_output(cmd, timeout=10, stderr=sp.DEVNULL, text=True).strip()
    except (OSError, sp.SubprocessError):
        return ""


def active(unit):
    return read("systemctl", "is-active", unit) == "active"


def paths(cfg):
    ins = cfg.get("inbounds", [])
    outs = cfg.get("outbounds", [])
    rules = cfg.get("routing", {}).get("rules", [])
    def meter(tag):
        return tag.startswith("lastos-limit-")
    client = {i.get("tag") for i in ins if i.get("protocol") == "vless"}
    relay = {i.get("tag") for i in ins if i.get("protocol") == "socks"}
    hits = [r for r in rules if meter(r.get("outboundTag", ""))]
    def matched(tags):
        return sum(bool(tags.intersection(r.get("inboundTag", tags))) for r in hits)
    return dict(vless=sum(i.get("protocol") == "vless" for i in ins),
                socks=sum(i.get("protocol") == "socks" for i in ins),
                meters=sum(meter(o.get("tag", "")) for o in outs),
                client_rules=matched(client), possible_relay_rules=matched(relay),
                ru_socks=sum(o.get("tag") in ("ru-v4","ru-dual") and
                             o.get("protocol") == "socks" for o in outs),
                split_rules=sum(r.get("outboundTag") in ("ru-v4","ru-dual") for r in rules))


def inspect(side):
    print("ROLE", side, "CPU", os.cpu_count(), "PYTHON", sys.version.split()[0])
    for unit in (UNIT, "xray", "sing-box", "lastvn-hq", "lastvn-vpn-shadow.timer",
                 "docker", "postgresql", "lastvn-portal", "lastvn-ru6-egress",
                 "wg-quick@lv-ru6", "lastvn-sub-upload"):
        print(unit, read("systemctl", "show", unit, "-p", "ActiveState", "--value") or "unknown")
    if BIN.is_file():
        source = BIN.read_text()
        print("METER", audit.identify(source), "PG_BOOT", "vpn.boot(db)" in source,
              "PG_DRAIN", "vpn.drain(" in source)
    print("USAGE_FILE", Path("/var/lib/lastos-limits/usage.db").is_file(),
          "PG_SOCKET", Path("/var/lib/lastvn-shop-socket/.s.PGSQL.5432").exists())
    for path, kind in [("/etc/lastos-limits.json", "limits"),
                       ("/usr/local/etc/xray/config.json", "xray"),
                       ("/etc/lastos-limits-egress.json", "meter_egress"),
                       ("/etc/lastvn-ru6/egress.json", "relay_egress"),
                       ("/etc/lastvn-hq.json", "hq")]:
        try:
            cfg = json.loads(Path(path).read_text())
            if kind == "limits":
                print("ACCOUNTS", len(cfg), "CAPPED", sum(bool(x.get("mbps")) for x in cfg.values()),
                      "QUOTA", sum(bool(x.get("quota")) for x in cfg.values()))
            elif kind != "hq":
                print(kind, paths(cfg))
            else:
                print("HQ", {k: cfg[k] for k in ("pool","cir","pir","shared")
                             if type(cfg.get(k)) in (int, bool)})
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            print(kind, "unavailable")
    images = read("docker", "ps", "--format", "{{.Image}}").splitlines()
    print("DOCKER_RUNNING", len(images), "PG_IMAGES",
          sum("postgres" in i.lower() or "lastvn-stage-pg" in i for i in images))
    sql = """BEGIN READ ONLY;
    SET LOCAL statement_timeout='2s';
    SELECT current_setting('server_version_num'), count(*),
           count(t.name), count(s.name)
      FROM lastvn.limits l LEFT JOIN lastvn.traffic t USING(name)
      LEFT JOIN lastvn.subscriptions s USING(name);
    ROLLBACK;"""
    result = read("docker", "exec", "-u", "postgres", "lastvn-unified17-db-1",
                  "psql", "-XqAtw", "-v", "ON_ERROR_STOP=1", "-d", "lastvn_accounts", "-c", sql)
    print("PG_VERSION_LIMITS_TRAFFIC_SUBS", result or "unavailable")
    print("INSPECTION_ONLY")


def target(source, action):
    if action == "apply-fast":
        updated = stage.candidate(source)
        patch.verify((patch.ROOT / "lastos-limits.py").read_text())
        return updated
    original = BACK.read_text()
    need(stage.candidate(original) == source, "REFUSE_DRIFT")
    return original


def replace(path, data, info):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            out.write(data)
            out.flush()
            os.fchown(out.fileno(), info.st_uid, info.st_gid)
            os.fchmod(out.fileno(), stat.S_IMODE(info.st_mode))
            os.fsync(out.fileno())
            out.close()
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def restart():
    sp.run(["systemctl", "restart", UNIT], timeout=90, check=True)
    time.sleep(4)
    need(active(UNIT) and Path("/run/lastos-limits/control.sock").is_socket(),
         "METER_NOT_READY")


def upgrade(action):
    info = BIN.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o6022,
         "UNSAFE_BINARY")
    before = BIN.read_bytes()
    source = before.decode()
    if action == "apply-fast" and audit.identify(source) == "FAST_PATH":
        print("ALREADY_FAST")
        return
    need(active(UNIT) and Path("/run/lastos-limits/control.sock").is_socket(), "METER_NOT_READY")
    need(str(BIN) in read("systemctl", "show", UNIT, "-p", "ExecStart", "--value"),
         "UNEXPECTED_UNIT")
    after = target(source, action).encode()
    if action == "apply-fast":
        if not BACK.exists():
            with BACK.open("xb") as out:
                out.write(before)
                out.flush()
                os.fsync(out.fileno())
        need(BACK.read_bytes() == before, "BACKUP_CONFLICT")
    need(BIN.read_bytes() == before, "SOURCE_CHANGED")
    replace(BIN, after, info)
    try:
        restart()
    except BaseException:
        need(BIN.read_bytes() == after, "SOURCE_CHANGED")
        replace(BIN, before, info)
        restart()
        print("PREVIOUS_FILE_RESTORED")
        raise
    print("METER_ACTIVE", audit.identify(BIN.read_text()), "DATABASE_UNCHANGED")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("side", choices=["ru", "de"])
    parser.add_argument("action", choices=["check", "apply-fast", "rollback-fast"])
    args = parser.parse_args()
    if args.action == "check":
        inspect(args.side)
    else:
        import fcntl
        need(os.geteuid() == 0, "ROOT_REQUIRED")
        os.umask(0o077)
        with open("/run/lock/lastos-admin.lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            upgrade(args.action)
