"""Server-only session checks. Keep no raw network or device identifiers."""

import hashlib
import hmac
import ipaddress
import secrets
import time

COOKIE = "__Host-lastvn_browser"
SCHEMA = """
CREATE TABLE IF NOT EXISTS session_context(
 sid TEXT PRIMARY KEY, proof TEXT, agent TEXT, hints TEXT, network TEXT, seen INTEGER);
CREATE TRIGGER IF NOT EXISTS clear_context AFTER DELETE ON sessions
 BEGIN DELETE FROM session_context WHERE sid=OLD.id; END;
CREATE TABLE IF NOT EXISTS portal_security(stamp INTEGER,name TEXT,event TEXT);
CREATE INDEX IF NOT EXISTS security_age ON portal_security(stamp);
"""


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def context(headers, sid):
    try:
        ip = ipaddress.ip_address(headers.get("X-Real-IP", ""))
        network = str(
            ipaddress.ip_network((ip, 24 if ip.version == 4 else 56), strict=False)
        )
    except ValueError:
        network = ""
    ua = headers.get("User-Agent", "")[:512]
    hints = "|".join(
        headers.get(k, "")[:96]
        for k in ("Accept-Language", "Sec-CH-UA-Platform", "Sec-CH-UA-Mobile")
    )
    return (
        digest(sid + ua),
        digest(sid + hints),
        digest(sid + network),
        any(s in ua.lower() for s in ("headless", "selenium", "webdriver")),
    )


def bind(db, key, headers):
    sid = digest(key)
    proof = secrets.token_urlsafe(32)
    with db:
        db.execute(
            "INSERT INTO session_context SELECT id,?,?,?,?,? FROM sessions WHERE id=?",
            (digest(proof), *context(headers, sid)[:3], int(time.time()), sid),
        )
    return proof


def valid(db, key, proof, headers):
    sid = digest(key)
    now = int(time.time())
    with db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute(
            "SELECT c.*,s.name FROM session_context c JOIN sessions s ON s.id=c.sid WHERE c.sid=? AND s.expires>?",
            (sid, now),
        ).fetchone()
        if not row:
            return False
        agent, hints, network, automated = context(headers, sid)
        changed = network != row["network"]
        concurrent = changed and now - row["seen"] < 10 and agent != row["agent"]
        score = (
            2 * (agent != row["agent"])
            + 2 * (hints != row["hints"])
            + int(concurrent)
            + int(automated and changed)
        )
        if not hmac.compare_digest(digest(proof), row["proof"]) or score >= 4:
            db.execute("DELETE FROM sessions WHERE id=?", (sid,))
            db.execute(
                "INSERT INTO portal_security VALUES(?,?,'SESSION_REVOKED')",
                (now, row["name"]),
            )
            return False
        if changed or now > row["seen"]:
            db.execute(
                "UPDATE session_context SET network=?,seen=? WHERE sid=?",
                (network, now, sid),
            )
        return True


def cleanup(connect):
    from contextlib import closing
    import sqlite3

    while True:
        try:
            with closing(connect()) as db, db:
                now = int(time.time())
                db.execute(
                    "DELETE FROM portal_security WHERE stamp<=?", (now - 30 * 86400,)
                )
                db.execute("DELETE FROM sessions WHERE expires<=?", (now,))
                db.execute("DELETE FROM portal_signup WHERE expires<=?", (now,))
                db.execute(
                    "UPDATE portal_invites SET status='EXPIRED',token=NULL WHERE status IN ('APPROVED','AWAITING_REGISTRATION') AND expires<=?",
                    (now,),
                )
        except sqlite3.Error:
            pass
        time.sleep(300)
