"""Offline recovery rehearsal. Verify both DE parts without extracting secrets."""

import argparse
import time
from contextlib import closing
from pathlib import Path

from config_backup import unpack
from rollout import restore
from scheduled import DAY, week_start


def verify(data_dir, config_dir, week, data_key, config_key):
    if week != week_start(week * DAY) or data_key == config_key:
        raise ValueError("Invalid archive parameters")
    source = data_dir / f"full-{week}.enc"
    if source.is_symlink() or not source.is_file():
        raise ValueError("Missing data archive")
    configs = unpack(config_dir / f"weekly-{week}.enc", config_key)
    with closing(restore(source.read_bytes(), data_key)) as db:
        if db.execute("SELECT day FROM snapshot_week").fetchall() != [(week,)]:
            raise ValueError("Mismatched week")
        for table in (
            "sessions",
            "notices",
            "security_events",
            "resets",
            "oidc",
            "proofs",
        ):
            if db.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone():
                raise ValueError("Unexpected temporary records")
        for table in (
            "users",
            "subscriptions",
            "devices",
            "device_credentials",
            "admin_audit",
        ):
            db.execute(f"SELECT 1 FROM {table} LIMIT 0")
        if db.execute(
            "SELECT 1 FROM admin_audit WHERE ts IS NULL OR ts<? OR ts>=? LIMIT 1",
            ((week - 7) * DAY, week * DAY),
        ).fetchone():
            raise ValueError("Audit period mismatch")
    return len(configs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data", type=Path)
    parser.add_argument("config", type=Path)
    parser.add_argument("keys", type=Path)
    parser.add_argument("--week", type=int, default=week_start(time.time()))
    args = parser.parse_args()
    try:
        count = verify(
            args.data,
            args.config,
            args.week,
            (args.keys / "backup.key").read_bytes(),
            (args.keys / "config.key").read_bytes(),
        )
    except Exception as exc:  # noqa: BLE001 - never include archive data or paths
        raise SystemExit("WEEK_FAILED " + type(exc).__name__) from None
    print("WEEK_OK", args.week, "configs", count)


if __name__ == "__main__":
    main()
