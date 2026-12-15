"""Local DE data snapshots. Never send these full database copies to RU."""

import fcntl
import os
import re
import sqlite3
import tempfile
import time
from contextlib import closing, contextmanager
from pathlib import Path

from rollout import backup, restore

DAY = 86400


def week_start(timestamp):
    # Monday, UTC, expressed as days since the Unix epoch.
    day = int(timestamp) // DAY
    return day - (day + 3) % 7


class Deferred(Exception):
    """Retry later, keeping the previous verified snapshot."""


def check_pressure(metrics, now):
    try:
        text = metrics.read_text()
    except OSError as exc:
        raise Deferred("Missing telemetry") from exc
    stamp = re.findall(
        r"^lastvn_sample_timestamp_seconds (\d{1,12})$", text, re.MULTILINE
    )
    level = re.findall(r"^lastvn_governor_level ([0-4])$", text, re.MULTILINE)
    if (
        len(stamp) != 1
        or not 0 <= now - int(stamp[0]) <= 20
        or level not in (["0"], ["1"], ["2"])
    ):
        raise Deferred("High pressure or stale telemetry")


def snapshot(
    db,
    key,
    destination,
    metrics=Path("/run/lastvn-hq/lastvn.prom"),
    *,
    audit_day=None,
    full_day=None,
):
    """Caller owns a private destination directory and a dedicated DB connection."""
    if (
        len(key) != 32
        or destination.is_symlink()
        or destination.parent.stat().st_mode & 0o077
    ):
        raise ValueError("Require a 256-bit key and private backup directory")
    start = time.monotonic()
    last = None

    def guard(force=False):
        nonlocal last
        now = time.monotonic()
        if now - start > 120:
            raise Deferred("Snapshot deadline")
        if force or last is None or now - last >= 1:
            check_pressure(metrics, time.time())
            last = now

    guard()
    if audit_day is None:
        blob = backup(
            db,
            key,
            guard=guard,
            prepare=lambda db_copy: prepare_data(db_copy, full_day),
        )
        tables = ("users", "subscriptions", "devices", "device_credentials")
    else:
        with closing(sqlite3.connect(":memory:")) as audit:
            audit.execute(
                "CREATE TABLE admin_audit(ts INTEGER, uid TEXT, action TEXT, target TEXT)"
            )
            rows = db.execute(
                "SELECT ts,uid,action,target FROM admin_audit WHERE ts>=? AND ts<?",
                (audit_day * 86400, (audit_day + 1) * 86400),
            )
            with audit:
                while batch := rows.fetchmany(256):
                    guard()
                    audit.executemany("INSERT INTO admin_audit VALUES(?,?,?,?)", batch)
            blob = backup(audit, key, guard=guard)
        tables = ("admin_audit",)

    def verify(path):
        with closing(restore(path.read_bytes(), key)) as restored:
            for table in tables:
                restored.execute(f"SELECT 1 FROM {table} LIMIT 0")
            if full_day is not None:
                marker = restored.execute("SELECT day FROM snapshot_week").fetchall()
                if marker != [(full_day,)]:
                    raise ValueError("Invalid weekly snapshot")

    publish(destination, blob, guard, verify)


def publish(destination, blob, guard, verify):
    """Only publish a verified encrypted file on the same filesystem."""
    guard(True)
    with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            for index in range(0, len(blob), 262144):
                guard()
                out.write(blob[index : index + 262144])
            out.flush()
            os.fsync(out.fileno())
            guard(True)
            verify(tmp)
            guard(True)
            os.replace(tmp, destination)
            fd = os.open(destination.parent, os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            tmp.unlink(missing_ok=True)


def prepare_data(copy, full_day=None):
    # Work exclusively on the detached copy. Do not revive pending logins,
    # deliver old notices or extend the lifetime of security logs on restore.
    copy.execute("PRAGMA foreign_keys=ON")
    copy.execute("PRAGMA secure_delete=ON")
    with copy:
        for table in (
            "security_events",
            "notices",
            "sessions",
            "attempts",
            "oidc",
            "proofs",
            "consumed",
            "resets",
            "initial_resets",
            "enrollment_tokens",
        ):
            copy.execute(f"DELETE FROM {table}")
        copy.execute("DROP TABLE IF EXISTS snapshot_week")
        if full_day is None:
            copy.execute("DELETE FROM admin_audit")
        else:
            copy.execute("CREATE TABLE snapshot_week(day INTEGER NOT NULL)")
            copy.execute("INSERT INTO snapshot_week VALUES(?)", (full_day,))
            copy.execute(
                "DELETE FROM admin_audit WHERE ts IS NULL OR ts<? OR ts>=?",
                ((full_day - 7) * DAY, full_day * DAY),
            )
    copy.execute("VACUUM")


def run_due(source, folder, key, metrics, now=None):
    """UTC six-hour slots. Failed attempts never mark the slot complete."""
    if len(key) != 32 or folder.is_symlink() or folder.stat().st_mode & 0o077:
        raise ValueError("Unsafe backup settings")
    with lock_directory(folder):
        slot = int(time.time() if now is None else now) // 21600
        day = slot // 4 - 1
        week = week_start(slot * 21600)
        jobs = [
            ("data", slot, 28, None),
            ("audit", day, 7, day),
            ("full", week, 14, None),
        ]
        status = "CURRENT"
        for kind, index, keep, audit_day in jobs:
            output = folder / f"{kind}-{index}.enc"
            if output.is_symlink():
                raise ValueError("Unsafe snapshot path")
            if output.exists():
                if not output.is_file() or output.stat().st_size < 29:
                    raise ValueError("Invalid snapshot")
                continue
            if source.is_symlink() or not source.is_file():
                raise ValueError("Missing source")
            with closing(
                sqlite3.connect(
                    source.resolve().as_uri() + "?mode=ro", uri=True, timeout=1
                )
            ) as db:
                db.execute("PRAGMA query_only=ON")
                snapshot(
                    db,
                    key,
                    output,
                    metrics,
                    audit_day=audit_day,
                    full_day=week if kind == "full" else None,
                )
            for old in folder.glob(f"{kind}-*.enc"):
                match = re.fullmatch(kind + r"-([0-9]+)\.enc", old.name)
                if (
                    match
                    and int(match[1]) <= index - keep
                    and old.is_file()
                    and not old.is_symlink()
                ):
                    old.unlink()
            status = "VERIFIED"
        return status


@contextmanager
def lock_directory(folder):
    fd = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Deferred("Busy") from exc
        yield
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        print(
            run_due(
                Path("/var/lib/lastvn-auth/control.db"),
                Path(os.environ["STATE_DIRECTORY"]),
                (Path(os.environ["CREDENTIALS_DIRECTORY"]) / "backup.key").read_bytes(),
                Path("/run/lastvn-hq/lastvn.prom"),
            )
        )
    except Deferred:
        print("BACKUP_DEFERRED")
    except Exception as error:  # noqa: BLE001 - do not write exception details to the journal
        print("BACKUP_FAILED", type(error).__name__)
        raise SystemExit(1)
