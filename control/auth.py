"""LastVN Auth. One connection per worker. Only trusted adapters supply context."""

import ipaddress
import re
import secrets
import sqlite3
import time
from pathlib import Path
from uuid import uuid4

from argon2 import PasswordHasher, Type
from argon2.exceptions import VerificationError

from oidc import CALLBACK, digest

PASSWORD = PasswordHasher(type=Type.ID, memory_cost=65536, time_cost=3, parallelism=1)
DUMMY = PASSWORD.hash(secrets.token_urlsafe())
COOKIE = "__Host-lastvn_session"
DAY = 86400


class Denied(Exception):
    pass


def require(ok):
    if not ok:
        raise Denied()


def password(value):
    require(
        isinstance(value, str) and 10 <= len(value) <= 128 and value.strip() == value
    )
    return PASSWORD.hash(value)


def check_password(encoded, value):
    require(isinstance(value, str) and len(value) <= 128)
    try:
        PASSWORD.verify(encoded, value)
    except VerificationError:
        raise Denied() from None


def context(ip, agent="", fingerprint="", asn=""):
    addr = ipaddress.ip_address(ip)
    addr = getattr(addr, "ipv4_mapped", None) or addr
    prefix = 24 if addr.version == 4 else 56
    return (
        digest(str(ipaddress.ip_network((addr, prefix), strict=False))),
        digest(agent),
        digest(fingerprint),
        digest(str(asn)),
        bool(re.search(r"headless|webdriver|selenium", agent, re.IGNORECASE)),
    )


def cookie(token=""):
    return f"{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={900 if token else 0}"


class Auth:
    def __init__(
        self, path, telegram=None, mailer=None, *, invite_ttl=DAY, previous=None
    ):
        require(type(invite_ttl) is int and invite_ttl > 0)
        self.previous = previous
        self.ttl = invite_ttl
        self.history = {}
        self.tg = telegram
        self.mailer = mailer
        self.path = path
        self.db = sqlite3.connect(path, timeout=5)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(Path(__file__).with_name("schema.sql").read_text())
        self.cleanup()

    def now(self):
        return int(time.time())

    def row(self, sql, *args):
        return self.db.execute(sql, args).fetchone()

    def notify(self, uid, body):
        self.db.execute(
            "INSERT INTO notices(uid,body,ts) VALUES(?,?,?)", (uid, body, self.now())
        )

    def event(self, uid, event):
        self.db.execute(
            "INSERT INTO security_events VALUES(?,?,?)", (self.now(), uid, event)
        )
        for admin in self.db.execute("SELECT id FROM users WHERE role='ADMIN'"):
            self.notify(admin[0], "Событие безопасности · " + event)

    def cleanup(self):
        now = self.now()
        self.history = {k: v for k, v in self.history.items() if now - v[0] < 10}
        with self.db:
            for table in (
                "sessions",
                "attempts",
                "oidc",
                "proofs",
                "consumed",
                "resets",
                "initial_resets",
                "approvals",
                "mail_confirmations",
            ):
                self.db.execute(f"DELETE FROM {table} WHERE expires<=?", (now,))
            for table in ("security_events", "admin_audit", "notices"):
                self.db.execute(f"DELETE FROM {table} WHERE ts<=?", (now - 30 * DAY,))
            self.db.execute(
                """UPDATE invitations SET status='EXPIRED',token=NULL
                WHERE status='AWAITING_REGISTRATION' AND expires<=?""",
                (now,),
            )

    def limit(self, *buckets):
        now = self.now()
        with self.db:
            for name, cap in buckets:
                key = digest(name)
                self.db.execute(
                    "DELETE FROM attempts WHERE bucket=? AND expires<=?", (key, now)
                )
                self.db.execute(
                    """INSERT INTO attempts VALUES(?,1,?)
                    ON CONFLICT(bucket) DO UPDATE SET n=n+1""",
                    (key, now + 60),
                )
                require(
                    self.row("SELECT n FROM attempts WHERE bucket=?", key)[0] <= cap
                )

    def begin(self, browser, purpose, ctx):
        require(
            self.tg
            and len(browser) >= 32
            and purpose in ("login", "register", "recover", "bind")
        )
        self.limit(("oidc" + ctx[0], 30))
        with self.db:
            return self.tg.begin(self.db, browser, purpose, self.now())

    def callback(self, browser, state, code, redirect):
        require(self.tg and redirect == CALLBACK and 0 < len(code) <= 4096)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            flow = self.row(
                "SELECT * FROM oidc WHERE state=? AND browser=? AND expires>?",
                digest(state),
                digest(browser),
                self.now(),
            )
            require(flow)
            self.db.execute("DELETE FROM oidc WHERE state=?", (flow["state"],))
            require(
                self.db.execute(
                    "INSERT OR IGNORE INTO consumed VALUES(?,?)",
                    (digest(code), self.now() + 900),
                ).rowcount
            )
        try:
            sub, tg, username = self.tg.verify(code, flow["verifier"], flow["nonce"])
        except Exception:  # noqa: BLE001 - all provider failures must fail closed
            raise Denied() from None
        key = secrets.token_urlsafe(32)
        with self.db:
            require(flow["expires"] > self.now())
            self.db.execute(
                "INSERT INTO proofs VALUES(?,?,?,?,?,?,?)",
                (
                    digest(key),
                    digest(browser),
                    flow["intent"],
                    sub,
                    tg,
                    username,
                    self.now() + 120,
                ),
            )
        return key

    def proof(self, browser, key, purpose):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            p = self.row(
                "SELECT * FROM proofs WHERE token=? AND browser=? AND purpose=? AND expires>?",
                digest(key),
                digest(browser),
                purpose,
                self.now(),
            )
            require(p)
            self.db.execute("DELETE FROM proofs WHERE token=?", (p["token"],))
        return p

    def identity(self, p):
        row = self.row(
            "SELECT uid FROM user_identities WHERE sub=? AND telegram=?",
            p["sub"],
            p["telegram"],
        )
        require(row)
        return row[0]

    def login(self, identifier, value, ctx, old="", *, browser="", proof=""):
        self.limit(
            ("auth" + ctx[0], 30),
            ("telegram" + ctx[0], 15) if proof else ("login" + identifier.lower(), 8),
            ("global", 120),
        )
        p = self.proof(browser, proof, "login") if proof else None
        if not p:
            row = self.row(
                "SELECT id,password FROM users WHERE login=? OR mail=?",
                identifier,
                identifier,
            )
            try:
                check_password(row["password"] if row else DUMMY, value)
            except Denied:
                with self.db:
                    self.db.execute(
                        "INSERT INTO security_events VALUES(?,?,?)",
                        (self.now(), row["id"] if row else None, "Вход отклонён"),
                    )
                raise
            require(row)
        key = secrets.token_urlsafe(32)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if p:
                uid = self.identity(p)
            else:
                uid = row["id"]
                require(
                    self.row(
                        "SELECT 1 FROM users WHERE id=? AND password=?",
                        uid,
                        row["password"],
                    )
                )
            self.db.execute("DELETE FROM sessions WHERE sid=?", (digest(old),))
            self.db.execute(
                "INSERT INTO sessions VALUES(?,?,?,?,?,?,?)",
                (digest(key), uid, self.now() + 900, *ctx[:4]),
            )
        return key

    def current(self, key, ctx):
        row = self.row(
            """SELECT s.*,u.role FROM sessions s JOIN users u ON u.id=s.uid
            WHERE s.sid=? AND expires>?""",
            digest(key),
            self.now(),
        )
        require(row)
        network, agent, fp, asn, automated = ctx
        sid = row["sid"]
        now = self.now()
        previous = self.history.get(sid)
        concurrent = bool(
            previous
            and now - previous[0] < 10
            and previous[1] != network
            and (previous[2] != agent or previous[3] != fp)
        )
        # Preliminary thresholds. No single network, ASN, or automation change is enough.
        score = (
            2 * (fp != row["fingerprint"])
            + 2 * (agent != row["agent"])
            + int(network != row["network"] and asn != row["asn"])
            + int(automated)
            + int(concurrent)
        )
        if len(self.history) >= 8192:
            self.history.clear()
        self.history[sid] = (now, network, agent, fp)
        if score >= 4:
            with self.db:
                self.db.execute("DELETE FROM sessions WHERE sid=?", (digest(key),))
                self.event(row["uid"], "Сессия отозвана")
            raise Denied()
        return row

    def reauth(self, key, ctx, value):
        row = self.current(key, ctx)
        self.limit(("reauth" + row["uid"], 6))
        encoded = self.row("SELECT password FROM users WHERE id=?", row["uid"])[0]
        check_password(encoded, value)
        return self.current(key, ctx)["uid"]

    def logout(self, key, ctx, all_sessions=False):
        uid = self.current(key, ctx)["uid"]
        with self.db:
            if all_sessions:
                self.db.execute("DELETE FROM sessions WHERE uid=?", (uid,))
            else:
                self.db.execute("DELETE FROM sessions WHERE sid=?", (digest(key),))

    def available(self, field, value, uid=None):
        if not self.previous:
            return True
        old = self.previous.lookup(field, value)
        if not old:
            return True
        return bool(
            uid
            and self.row(
                "SELECT 1 FROM account_links WHERE uid=? AND ref=?", uid, old["ref"]
            )
        )

    def initial(self, old, encoded, p):
        require(
            old and not self.row("SELECT 1 FROM account_links WHERE ref=?", old["ref"])
        )
        uid = str(uuid4())
        self.db.execute(
            "INSERT INTO users(id,login,password,mail) VALUES(?,?,?,?)",
            (uid, old["name"], encoded, old["mail"]),
        )
        self.db.execute("INSERT INTO account_links VALUES(?,?)", (uid, old["ref"]))
        self.db.execute("DELETE FROM initial_resets WHERE ref=?", (old["ref"],))
        if p:
            self.db.execute(
                "INSERT INTO user_identities VALUES(?,?,?)",
                (uid, p["sub"], p["telegram"]),
            )
        return uid

    def bind(self, key, ctx, value, browser, proof):
        uid = self.reauth(key, ctx, value)
        p = self.proof(browser, proof, "bind")
        require(self.available("telegram", p["telegram"], uid))
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            require(self.current(key, ctx)["uid"] == uid)
            self.db.execute("DELETE FROM user_identities WHERE uid=?", (uid,))
            self.db.execute(
                "INSERT INTO user_identities VALUES(?,?,?)",
                (uid, p["sub"], p["telegram"]),
            )
            self.db.execute("DELETE FROM sessions WHERE uid=?", (uid,))
            self.event(uid, "Привязка Telegram изменена")

    def request_reset(self, mail, ctx):
        require(self.mailer)
        self.limit(("reset" + ctx[0], 8), ("mail" + mail.lower(), 3))
        row = self.row("SELECT id,mail FROM users WHERE mail=?", mail)
        if row:
            key = secrets.token_urlsafe(32)
            with self.db:
                self.db.execute("DELETE FROM resets WHERE uid=?", (row["id"],))
                self.db.execute(
                    "INSERT INTO resets VALUES(?,?,?)",
                    (digest(key), row["id"], self.now() + 600),
                )
            self.mailer(row["mail"], key)
        elif self.previous:
            old = self.previous.lookup("mail", mail)
            if old and not self.row(
                "SELECT 1 FROM account_links WHERE ref=?", old["ref"]
            ):
                key = secrets.token_urlsafe(32)
                with self.db:
                    self.db.execute(
                        "INSERT OR REPLACE INTO initial_resets VALUES(?,?,?,?)",
                        (digest(key), old["ref"], self.now() + 600, old["mail"]),
                    )
                self.mailer(old["mail"], key)

    def recover(self, key, new, ctx, browser=""):
        self.limit(("recover" + ctx[0], 8))
        p = self.proof(browser, key, "recover") if browser else None
        encoded = password(new)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if p:
                old = (
                    self.previous.lookup("telegram", p["telegram"])
                    if self.previous
                    else None
                )
                if old and not self.row(
                    "SELECT 1 FROM account_links WHERE ref=?", old["ref"]
                ):
                    uid = self.initial(old, encoded, p)
                else:
                    uid = self.identity(p)
            else:
                r = self.row(
                    "SELECT uid FROM resets WHERE token=? AND expires>?",
                    digest(key),
                    self.now(),
                )
                if not r and self.previous:
                    first = self.row(
                        "SELECT ref,mail FROM initial_resets WHERE token=? AND expires>?",
                        digest(key),
                        self.now(),
                    )
                    require(first)
                    old = self.previous.lookup("mail", first["mail"])
                    require(old and old["ref"] == first["ref"])
                    uid = self.initial(old, encoded, None)
                else:
                    require(r)
                    uid = r[0]
            self.db.execute("UPDATE users SET password=? WHERE id=?", (encoded, uid))
            self.db.execute("DELETE FROM resets WHERE uid=?", (uid,))
            self.db.execute("DELETE FROM sessions WHERE uid=?", (uid,))
            self.event(uid, "Пароль изменён")

    def invite(self, uid, username):
        name = username.strip().removeprefix("@").lower()
        require(re.fullmatch("[a-z][a-z0-9_]{4,31}", name))
        ref = str(uuid4())
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            require(
                self.row(
                    "SELECT 1 FROM subscriptions WHERE uid=? AND status='ACTIVE' AND expires>?",
                    uid,
                    self.now(),
                )
            )
            inserted = self.db.execute(
                """INSERT OR IGNORE INTO invitations(id,owner,username,status)
                                      VALUES(?,?,?,'PENDING')""",
                (ref, uid, name),
            )
            if not inserted.rowcount:
                return "Заявка на подключение данного пользователя уже находится на рассмотрении."
            for admin in self.db.execute("SELECT id FROM users WHERE role='ADMIN'"):
                self.notify(admin[0], "Новая заявка · @" + name)
        return "Заявка направлена администратору на рассмотрение."

    def list_requests(self, uid, admin=False):
        if admin:
            require(self.row("SELECT 1 FROM users WHERE id=? AND role='ADMIN'", uid))
        return [
            dict(r)
            for r in self.db.execute(
                "SELECT id,username,status FROM invitations WHERE owner=? OR ? ORDER BY rowid DESC",
                (uid, int(admin)),
            )
        ]

    def decide(self, key, ctx, value, ref, action):
        uid = self.reauth(key, ctx, value)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            require(self.current(key, ctx)["role"] == "ADMIN")
            self.transition(uid, ref, action)

    def prepare_bot(self, key, ctx, value, ref, action):
        uid = self.reauth(key, ctx, value)
        require(action in ("APPROVED", "REJECTED", "CANCELLED", "ACTIVE"))
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            require(self.current(key, ctx)["role"] == "ADMIN")
            require(self.row("SELECT 1 FROM user_identities WHERE uid=?", uid))
            self.db.execute(
                "DELETE FROM approvals WHERE uid=? AND target=?", (uid, ref)
            )
            self.db.execute(
                "INSERT INTO approvals VALUES(?,?,?,?,?,?)",
                (
                    secrets.token_urlsafe(16),
                    uid,
                    digest(key),
                    ref,
                    action,
                    self.now() + 120,
                ),
            )

    def confirm_bot(self, uid, grant):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            r = self.row(
                """SELECT a.* FROM approvals a JOIN users u ON u.id=a.uid
                JOIN sessions s ON s.sid=a.sid AND s.uid=a.uid
                WHERE a.uid=? AND a.token=? AND a.expires>? AND s.expires>? AND u.role='ADMIN'""",
                uid,
                grant,
                self.now(),
                self.now(),
            )
            require(r)
            self.transition(uid, r["target"], r["action"])

    def transition(self, uid, ref, action):
        self.db.execute("DELETE FROM approvals WHERE target=?", (ref,))
        r = self.row("SELECT * FROM invitations WHERE id=?", ref)
        require(r)
        if action in ("APPROVED", "REJECTED"):
            require(r["status"] == "PENDING")
            message = (
                "Заявка на подключение согласована."
                if action == "APPROVED"
                else "Заявка на подключение отклонена."
            )
            self.notify(r["owner"], message)
        elif action == "ACTIVE":
            require(r["status"] == "REGISTERED")
            self.db.execute(
                "INSERT INTO subscriptions VALUES(?,'ACTIVE',?)",
                (r["recipient"], self.now() + 30 * DAY),
            )
            self.notify(r["recipient"], "Ваша подписка активирована.")
        elif action == "CANCELLED":
            require(r["status"] in ("PENDING", "APPROVED", "AWAITING_REGISTRATION"))
        else:
            raise Denied()
        self.db.execute(
            "UPDATE invitations SET status=?,token=NULL WHERE id=?", (action, ref)
        )
        self.db.execute(
            "INSERT INTO admin_audit VALUES(?,?,?,?)", (self.now(), uid, action, ref)
        )

    def issue(self, uid, ref):
        token = secrets.token_urlsafe(32)
        with self.db:
            require(
                self.db.execute(
                    """UPDATE invitations SET status='AWAITING_REGISTRATION',
                token=?,expires=? WHERE id=? AND owner=? AND status='APPROVED'
                AND EXISTS(SELECT 1 FROM subscriptions WHERE uid=? AND status='ACTIVE' AND expires>?)""",
                    (digest(token), self.now() + self.ttl, ref, uid, uid, self.now()),
                ).rowcount
            )
        return "https://lastvn.ru/#invite=" + token

    def register(self, browser, proof, token, login, value):
        require(re.fullmatch("[a-zA-Z0-9_.-]{1,64}", login))
        p = self.proof(browser, proof, "register")
        require(
            self.available("name", login) and self.available("telegram", p["telegram"])
        )
        encoded = password(value)
        uid = str(uuid4())
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            r = self.row(
                """SELECT id FROM invitations WHERE token=? AND username=? AND
                status='AWAITING_REGISTRATION' AND expires>?""",
                digest(token),
                p["username"],
                self.now(),
            )
            require(r)
            self.db.execute(
                "INSERT INTO users(id,login,password) VALUES(?,?,?)",
                (uid, login, encoded),
            )
            self.db.execute(
                "INSERT INTO user_identities VALUES(?,?,?)",
                (uid, p["sub"], p["telegram"]),
            )
            self.db.execute(
                """UPDATE invitations SET recipient=?,status='REGISTERED',token=NULL
                               WHERE id=?""",
                (uid, r[0]),
            )
            for admin in self.db.execute("SELECT id FROM users WHERE role='ADMIN'"):
                self.notify(admin[0], "Регистрация завершена. Требуется активация.")

    def request_mail(self, key, ctx, value, mail):
        require(self.mailer)
        uid = self.reauth(key, ctx, value)
        address = mail.strip().lower()
        require(
            len(address) <= 254
            and re.fullmatch(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,63}", address)
        )
        self.limit(("confirm" + uid, 3), ("target" + address, 3))
        code = str(secrets.randbelow(10**8)).zfill(8)
        with self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO mail_confirmations VALUES(?,?,?,?,?)",
                (uid, digest(key), address, digest(key + ":" + code), self.now() + 600),
            )
            self.mailer.confirm(address, code)

    def verify_mail(self, key, ctx, code):
        uid = self.current(key, ctx)["uid"]
        self.limit(("code" + uid, 5))
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            row = self.row(
                "SELECT mail FROM mail_confirmations WHERE uid=? AND sid=? AND token=? AND expires>?",
                uid,
                digest(key),
                digest(key + ":" + code),
                self.now(),
            )
            require(row)
            require(self.available("mail", row["mail"], uid))
            self.db.execute("UPDATE users SET mail=? WHERE id=?", (row["mail"], uid))
            self.db.execute("DELETE FROM mail_confirmations WHERE uid=?", (uid,))
            self.db.execute("DELETE FROM resets WHERE uid=?", (uid,))
            self.db.execute(
                "DELETE FROM sessions WHERE uid=? AND sid<>?", (uid, digest(key))
            )
            self.event(uid, "Электронная почта подтверждена")
