"""OIDC login for accounts already linked by numeric Telegram ID."""

from pathlib import Path
import invitations
import json
import os
import re
import secrets
import threading
import time
from urllib.parse import parse_qs

BROWSER = "__Host-lastvn_oidc"
CALLBACK_PATH = "/auth/telegram/callback"
ORIGINS = ("https://lastvn.ru", "https://lastvn.ru:19443")
SCHEMA = """
CREATE TABLE IF NOT EXISTS oidc(
 state TEXT PRIMARY KEY, browser TEXT, verifier TEXT, nonce TEXT, intent TEXT, expires INTEGER);
CREATE TABLE IF NOT EXISTS consumed(code TEXT PRIMARY KEY, expires INTEGER);
"""
SLOTS = threading.BoundedSemaphore(2)


def configured():
    path = (
        Path(
            os.environ.get(
                "CREDENTIALS_DIRECTORY", "/run/credentials/lastvn-portal.service"
            )
        )
        / "oidc.json"
    )
    if not path.is_file():
        return None
    import sys

    sys.path.insert(0, str(Path(__file__).with_name("pyjwt.whl")))
    from oidc import Telegram

    params = json.loads(path.read_bytes())
    client = str(params["client_id"])
    secret = params["secret"]
    if (
        not re.fullmatch(r"[1-9][0-9]{4,19}", client)
        or not isinstance(secret, str)
        or not secret.strip()
    ):
        raise ValueError("Invalid OIDC credentials")
    return Telegram(client, secret)


def begin(app, db, provider, ip, origin, invitation=None):
    app.check(provider and not app.PUBLIC_ONLY and origin in ORIGINS)
    app.throttle(db, "oidc-start:" + ip, 20, 300)
    now = int(time.time())
    browser = secrets.token_urlsafe(32)
    with db:
        db.execute("DELETE FROM oidc WHERE expires<=?", (now,))
        db.execute("DELETE FROM consumed WHERE expires<=?", (now,))
        app.check(db.execute("SELECT COUNT(*) FROM oidc").fetchone()[0] < 2048)
        if invitation is not None:
            invitations.start(app, db, browser, invitation)
        url = provider.begin(
            db, browser, ("join:" if invitation is not None else "") + origin, now
        )
    return url, browser


def finish(app, db, provider, ip, query, browser, previous):
    app.check(provider and not app.PUBLIC_ONLY and browser and len(query) <= 4096)
    params = parse_qs(
        query, strict_parsing=True, keep_blank_values=True, max_num_fields=6
    )
    (state,) = params["state"]
    (code,) = params["code"]
    app.check(
        re.fullmatch("[a-zA-Z0-9_-]{43}", state)
        and 0 < len(code) <= 2048
        and "error" not in params
    )
    app.throttle(db, "oidc-return:" + ip, 30, 300)
    now = int(time.time())
    with db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute(
            "SELECT * FROM oidc WHERE state=? AND browser=? AND expires>?",
            (app.digest(state), app.digest(browser), now),
        ).fetchone()
        app.check(row)
        origin = row["intent"].removeprefix("join:")
        app.check(origin in ORIGINS)
        db.execute("DELETE FROM oidc WHERE state=?", (row["state"],))
        db.execute("INSERT INTO consumed VALUES(?,?)", (app.digest(code), now + 900))
    # No SQLite lock is held during the provider exchange.
    sub, uid, username = provider.verify(code, row["verifier"], row["nonce"])
    app.check(type(uid) is int and uid > 0 and isinstance(sub, str) and sub)
    with db:
        db.execute("BEGIN IMMEDIATE")
        if row["intent"].startswith("join:"):
            app.check(row["expires"] > time.time())
            invitations.confirm(app, db, browser, uid, username)
            return origin, None
        linked = db.execute(
            "SELECT name FROM telegram JOIN users USING(name) WHERE uid=?", (uid,)
        ).fetchone()
        app.check(linked and row["expires"] > time.time())
        db.execute("DELETE FROM sessions WHERE id=?", (app.digest(previous),))
        _, key = app.session(db, linked["name"])
    return row["intent"], key
