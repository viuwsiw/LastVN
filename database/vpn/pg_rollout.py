"""DE only. Replace the exact known outbox implementation, never migrate data."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess as sp
import sys
import time
from contextlib import closing

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from rollout import BIN, UNIT, active, need, read, replace, restart

STORE = Path("/opt/lastvn-vpn/lib/vpn_store.py")
BACK = Path("/root/lastvn-pgwriter-v1")
CACHE = Path("/var/lib/lastos-limits/usage.db")
DB = "lastvn-unified17-db-1"
ORIGINAL = (HERE / "vpn_store.py").read_bytes()


def candidate():
    source = ORIGINAL.decode()
    code = (HERE / "pg_writer.py").read_text()
    start, end = source.index("def replay(cache):"), source.index("def boot(cache):")
    result = (source[:start] + code + "\n\nreplay = MeterWriter(lambda role: connect(role))\n"
              "atexit.register(replay.close)\n\n" + source[end:]).encode()
    compile(result, str(STORE), "exec")
    return result


def docker(name):
    fields = "{{.Id}} {{.HostConfig.NanoCpus}} {{.HostConfig.Memory}} {{.State.Running}}"
    result = read("docker", "inspect", "--format", fields, name).split()
    need(len(result) == 4 and result[3] == "true", "CONTAINER_UNAVAILABLE")
    return result[0], int(result[1]), int(result[2])


def inventory():
    for line in read("docker", "ps", "--format", "{{.Names}} {{.Image}}").splitlines():
        name, image = line.split(maxsplit=1)
        if "postgres" not in image.lower() and name != DB and not name.startswith("lastvn-pg17"):
            continue
        _, cpu, memory = docker(name)
        print("CONTAINER", name, "CPU", cpu/1e9, "MiB", memory//2**20)
        result = read("docker", "exec", "-u", "postgres", name, "psql", "-XqAtw",
                      "-v", "ON_ERROR_STOP=1", "-d", "postgres", "-c",
                      """BEGIN READ ONLY; SET LOCAL statement_timeout='2s';
                      SELECT CASE WHEN datname IN ('lastvn','lastvn_accounts','lastvn_shop')
                             THEN datname ELSE 'other' END, numbackends, xact_commit
                      FROM pg_stat_database WHERE datname IS NOT NULL AND NOT datname LIKE 'template%';
                      ROLLBACK;""")
        print("DATABASE|SESSIONS|COMMITS", result or "unavailable", sep="\n")


def pending():
    with closing(sqlite3.connect(CACHE.resolve().as_uri()+"?mode=ro", uri=True, timeout=3)) as db:
        return db.execute("SELECT count(*) FROM vpn_outbox").fetchone()[0]


def probe(write_test=False):
    # The same systemd credential and socket group as the live Meter.
    code = """import sys
sys.path.insert(0, '/opt/lastvn-vpn/lib')
import vpn_store as v
with v.connect('vpn_meter') as db:
    if not v.policy(db): raise RuntimeError('EMPTY_POLICY')
    db.execute('SELECT name,downloaded,uploaded FROM lastvn.traffic LIMIT 1')
    if sys.argv[1] == 'write':
        import uuid
        v.write(db, [('probe'+uuid.uuid4().hex, 1, 2)])
        db.rollback()
"""
    sp.run(["systemd-run", "--quiet", "--wait", "--pipe", "--collect",
            "-p", "DynamicUser=yes", "-p", "SupplementaryGroups=lastvn-pg-meter",
            "-p", "LoadCredential=vpn_meter.pg:/etc/lastvn-vpn/vpn_meter.pg",
            "/usr/bin/python3", "-IB", "-c", code, "write" if write_test else "read"],
           check=True, timeout=25)


def ready():
    need(active(UNIT) and Path("/run/lastos-limits/control.sock").is_socket(), "METER_UNAVAILABLE")
    need(not active("lastvn-vpn-shadow.timer"), "SHADOW_ACTIVE")
    need("vpn.boot(db)" in BIN.read_text() and "vpn.drain(" in BIN.read_text(), "NO_PG_HOOK")
    need(str(BIN) in read("systemctl", "show", UNIT, "-p", "ExecStart", "--value"), "UNIT_MISMATCH")
    probe()
    for _ in range(5):
        if pending() == 0:
            return
        time.sleep(1)
    raise RuntimeError("OUTBOX_PENDING")


def backup(name, data):
    BACK.mkdir(mode=0o700, exist_ok=True)
    need(not BACK.is_symlink() and BACK.stat().st_uid == 0 and not BACK.stat().st_mode & 0o077,
         "BACKUP_PERMISSIONS")
    path = BACK / name
    if not path.exists():
        with path.open("xb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
    need(path.read_bytes() == data, "BACKUP_CONFLICT")


def change(undo):
    info = STORE.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022, "UNSAFE_FILE")
    before, after = ORIGINAL, candidate()
    if undo:
        before, after = after, ORIGINAL
    current = STORE.read_bytes()
    if current == after:
        ready()
        print("UNCHANGED")
        return
    need(current == before, "UNKNOWN_STORE")
    if undo:
        need((BACK/"original").read_bytes() == ORIGINAL, "BACKUP_MISMATCH")
    else:
        ready()
        backup("original", before)
    need(STORE.read_bytes() == before, "STORE_CHANGED")
    replace(STORE, after, info)
    try:
        if not undo:
            probe(True)
        restart()
        ready()
    except BaseException:
        if not undo:
            need(STORE.read_bytes() == after, "STORE_CHANGED")
            replace(STORE, before, info)
            restart()
            print("ORIGINAL_RESTORED")
        raise
    print("WRITER_RESTORED" if undo else "WRITER_ACTIVE", "OUTBOX_EMPTY")


def cpu_change(undo):
    cid, old, mem = docker(DB)
    low, high = 750000000, 1000000000
    data = json.dumps([cid, low, high]).encode()
    if undo:
        need((BACK/"cpu").read_bytes() == data, "CONTAINER_CHANGED")
        low, high = high, low
    else:
        need(mem == 512*1024**2 and STORE.read_bytes() == candidate(), "PROFILE_MISMATCH")
        ready()
    if old == high:
        print("CPU_UNCHANGED")
        return
    need(old == low, "UNEXPECTED_CPU")
    if not undo:
        backup("cpu", data)
    def update(value):
        sp.run(["docker", "update", "--cpus", str(value/1e9), cid],
               stdout=sp.DEVNULL, check=True, timeout=30)
        need(docker(DB) == (cid, value, mem), "CPU_VERIFY_FAILED")
    try:
        update(high)
        if not undo:
            ready()
    except BaseException:
        if not undo and docker(DB) == (cid, high, mem):
            update(low)
            print("CPU_RESTORED")
        raise
    print("CPU_OK", high/1e9)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["check","apply","rollback","cpu","undo-cpu"])
    action = parser.parse_args().action
    need(os.geteuid() == 0, "ROOT_REQUIRED")
    os.umask(0o077)
    if action == "check":
        inventory()
        data = STORE.read_bytes()
        print("WRITER", "stock" if data == ORIGINAL else "reuse" if data == candidate() else "unknown")
        need(data in (ORIGINAL, candidate()), "UNKNOWN_STORE")
        ready()
        print("DE_READY")
        return
    with open("/run/lock/lastos-admin.lock","a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if action in ("apply", "rollback"):
            change(action == "rollback")
        else:
            cpu_change(action == "undo-cpu")


if __name__ == "__main__":
    main()
