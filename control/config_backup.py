"""Private DE configuration snapshots. Only read fixed systemd credentials."""

import base64
import json
import os
import re
import time
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from scheduled import Deferred, check_pressure, lock_directory, publish, week_start

# The same names are explicitly mapped in lastvn-config-backup.service.
FILES = (
    "xray.json",
    "egress.json",
    "limits.json",
    "hq.json",
    "front.cfg",
    "domain.conf",
    "domain-direct.conf",
    "ws.conf",
    "auth.json",
)
MAX_BYTES = 1024 * 1024
AAD = b"LastVN-DE-config-v1/"
HISTORY = 28


def read_config(folder):
    data = {}
    remaining = MAX_BYTES - 32
    for name in FILES:
        path = folder / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("Missing or unsafe config")
        with path.open("rb") as stream:
            raw = stream.read(remaining + 1)
        if not raw.strip() or len(raw) > remaining:
            raise ValueError("Invalid configuration size")
        if name.endswith(".json") and not isinstance(json.loads(raw), dict):
            raise ValueError("Expected configuration object")
        remaining -= len(raw)
        data[name] = raw
    return data


def unpack(path, key, *, name=None):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_BYTES * 2:
        raise ValueError("Unsafe archive")
    blob = path.read_bytes()
    plain = AESGCM(key).decrypt(
        blob[:12], blob[12:], AAD + (name or path.name).encode()
    )
    data = json.loads(plain)
    if set(data) != set(FILES):
        raise ValueError("Unexpected configuration list")
    return {f: base64.b64decode(data[f], validate=True) for f in FILES}


def save(path, data, key, guard):
    nonce = os.urandom(12)
    raw = json.dumps({f: base64.b64encode(data[f]).decode() for f in FILES}).encode()
    blob = nonce + AESGCM(key).encrypt(nonce, raw, AAD + path.name.encode())

    def verify(tmp):
        if unpack(tmp, key, name=path.name) != data:
            raise ValueError("Configuration verification failed")

    publish(path, blob, guard, verify)


def archives(folder, prefix):
    entries = []
    for path in folder.glob(prefix + "-*.enc"):
        match = re.fullmatch(prefix + r"-([0-9]{1,15})\.enc", path.name)
        if match:
            if path.is_symlink() or not path.is_file():
                raise ValueError("Unsafe history")
            entries.append((int(match[1]), path))
    return sorted(entries, reverse=True)


def run_due(credentials, folder, metrics, now=None):
    if folder.is_symlink() or folder.stat().st_mode & 0o077:
        raise ValueError("Private directory required")
    key = (credentials / "config.key").read_bytes()
    if len(key) != 32:
        raise ValueError("Expected 256-bit configuration key")

    def guard(force=False):
        if force:
            check_pressure(metrics, time.time())

    with lock_directory(folder):
        guard(True)
        data = read_config(credentials)
        week = week_start(time.time() if now is None else now)
        changed = False
        for kind, keep in (("config", HISTORY), ("weekly", 2)):
            history = archives(folder, kind)
            if history:
                index, latest = history[0]
                previous = unpack(latest, key)
                if kind == "config" and previous == data:
                    continue
                if kind == "weekly" and index >= week:
                    continue
            index = week if kind == "weekly" else (history[0][0] + 1 if history else 1)
            save(folder / f"{kind}-{index}.enc", data, key, guard)
            changed = True
            for _, old in history[keep - 1 :]:
                old.unlink()
        return "VERIFIED" if changed else "CURRENT"


if __name__ == "__main__":
    try:
        print(
            run_due(
                Path(os.environ["CREDENTIALS_DIRECTORY"]),
                Path(os.environ["STATE_DIRECTORY"]).resolve(strict=True),
                Path("/run/lastvn-hq/lastvn.prom"),
            )
        )
    except Deferred:
        print("CONFIG_DEFERRED")
    except Exception as error:  # noqa: BLE001 - never emit source paths or content
        print("CONFIG_BACKUP_FAILED", type(error).__name__)
        raise SystemExit(1)
