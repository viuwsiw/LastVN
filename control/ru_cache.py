"""One DE-issued encrypted RU lease with a durable anti-rollback checkpoint."""

import hashlib
import json
import os
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from auth import require

MAX_PACKET = 2 * 1024 * 1024


class LeaseCache:
    def __init__(self, db, folder, key):
        require(
            isinstance(folder, Path) and folder.is_dir() and not folder.is_symlink()
        )
        require(
            folder.stat().st_uid == os.geteuid() and not folder.stat().st_mode & 0o077
        )
        require(len(key) == 32)
        self.db, self.path, self.key = db, folder / "ru-policy.enc", key
        db.execute("""CREATE TABLE IF NOT EXISTS ru_checkpoint(
            id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL,
            checksum BLOB NOT NULL, confirmed INTEGER NOT NULL)""")

    def state(self):
        return self.db.execute(
            "SELECT version,checksum,confirmed FROM ru_checkpoint WHERE id=1"
        ).fetchone()

    def parse(self, packet):
        require(28 <= len(packet) <= MAX_PACKET)
        raw = AESGCM(self.key).decrypt(packet[:12], packet[12:], b"RU")
        version, end, rows = json.loads(raw)
        require(type(version) is int and version > 0 and type(end) is int)
        require(all(type(until) is int and until <= end for _, _, until in rows))
        return version, end, hashlib.sha256(packet).digest()

    def stage(self, packet, now):
        version, end, checksum = self.parse(packet)
        require(now < end)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            old = self.state()
            if old and old[0] == version:
                require(old[1] == checksum)
                return
            require(not old or version > old[0])
            # Fence out the previous lease before any change to live meters.
            self.db.execute(
                "INSERT OR REPLACE INTO ru_checkpoint VALUES(1,?,?,0)",
                (version, checksum),
            )

    def publish(self, packet):
        version, _, checksum = self.parse(packet)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            old = self.state()
            require(old and old[0] == version and old[1] == checksum)
            with tempfile.NamedTemporaryFile(dir=self.path.parent, delete=False) as out:
                tmp = Path(out.name)
                try:
                    out.write(packet)
                    out.flush()
                    os.fsync(out.fileno())
                    require(tmp.read_bytes() == packet)
                    os.replace(tmp, self.path)
                    fd = os.open(self.path.parent, os.O_DIRECTORY)
                    try:
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                finally:
                    tmp.unlink(missing_ok=True)
            self.db.execute("UPDATE ru_checkpoint SET confirmed=1 WHERE id=1")

    def recover(self, now):
        old = self.state()
        if not old or not old[2]:
            return None
        require(not self.path.is_symlink() and self.path.is_file())
        require(
            self.path.stat().st_size <= MAX_PACKET
            and not self.path.stat().st_mode & 0o077
        )
        packet = self.path.read_bytes()
        version, end, checksum = self.parse(packet)
        require(version == old[0] and checksum == old[1])
        return packet if now < end else None
