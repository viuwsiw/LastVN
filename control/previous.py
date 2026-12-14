"""Read verified contact fields from the former account store, never password material."""

import hashlib
import sqlite3
from pathlib import Path


class Contacts:
    def __init__(self, path):
        self.db = sqlite3.connect(
            Path(path).resolve(strict=True).as_uri() + "?mode=ro", uri=True
        )
        self.db.execute("PRAGMA trusted_schema=OFF")
        self.db.execute("PRAGMA query_only=ON")
        self.db.row_factory = sqlite3.Row
        if self.db.execute(
            "SELECT 1 FROM users GROUP BY name COLLATE NOCASE HAVING count(*)>1 LIMIT 1"
        ).fetchone():
            raise ValueError("Ambiguous legacy login")
        self.lookup("name", "")

    def lookup(self, field, value):
        where = {
            "name": "u.name=? COLLATE NOCASE",
            "mail": "u.mail=? COLLATE NOCASE",
            "telegram": "t.uid=?",
        }[field]
        rows = self.db.execute(
            "SELECT u.name,u.mail,t.uid AS telegram FROM users u LEFT JOIN telegram t ON t.name=u.name WHERE "
            + where
            + " LIMIT 2",
            (value,),
        ).fetchall()
        if len(rows) > 1:
            raise ValueError("Ambiguous contact")
        if not rows:
            return None
        result = dict(rows[0])
        result["ref"] = hashlib.sha256(result["name"].encode()).hexdigest()
        return result
