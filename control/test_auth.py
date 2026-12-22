import base64
import hashlib
import json
import secrets
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from auth import DAY, Auth, Denied, context, cookie, password
from oidc import CALLBACK, ISSUER, Telegram
from service import ORIGIN, dispatch

CTX = context("192.0.2.1", "a", "fp", "123")
PW = "test-only-password"
BROWSER = secrets.token_urlsafe(32)


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.hashed = password(PW)
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(cls.key.public_key()))
        cls.jwk.update(kid="1", alg="RS256")

    def setUp(self):
        self.mail = []
        a = self.a = Auth(
            ":memory:",
            Telegram("123", "secret"),
            lambda m, k: self.mail.append(k),
        )
        self.addCleanup(a.db.close)
        self.clock = int(time.time())
        a.now = lambda: self.clock
        with a.db:
            for uid, tg, role in [("first", 1, "USER"), ("chief", 2, "ADMIN")]:
                a.db.execute(
                    "INSERT INTO users VALUES(?,?,?,?,?)",
                    (uid, uid, self.hashed, uid + "@invalid.test", role),
                )
                a.db.execute(
                    "INSERT INTO user_identities VALUES(?,?,?)", (uid, "sub" + uid, tg)
                )
            a.db.execute(
                "INSERT INTO subscriptions VALUES('first','ACTIVE',?)",
                (self.clock + DAY,),
            )

    def proof(self, purpose="register", **changes):
        url = self.a.begin(BROWSER, purpose, CTX)
        q = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        self.assertEqual(q["code_challenge_method"], "S256")
        self.assertEqual(q["redirect_uri"], CALLBACK)
        self.assertEqual(q["client_id"], "123")
        self.assertEqual(q["scope"], "openid profile")
        self.assertNotIn("secret", url)
        values = {
            "iss": ISSUER,
            "aud": "123",
            "nonce": q["nonce"],
            "iat": int(time.time()),
            "exp": int(time.time()) + 600,
            "id": 3,
            "sub": "third",
            "preferred_username": "Guest",
        }
        values.update(changes)

        def mock(path, body=None, headers=None):
            if path == "/token":
                form = parse_qs(body, keep_blank_values=True, strict_parsing=True)
                self.assertEqual(form["redirect_uri"], [q["redirect_uri"]])
                self.assertEqual(form["client_id"], [q["client_id"]])
                self.assertEqual(form["code"], [code])
                self.assertEqual(form["grant_type"], ["authorization_code"])
                self.assertEqual(headers["Authorization"], "Basic " + base64.b64encode(b"123:secret").decode())
                verifier = form["code_verifier"][0]
                self.assertEqual(
                    q["code_challenge"],
                    base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
                    .decode()
                    .rstrip("="),
                )
                return {
                    "id_token": jwt.encode(
                        values, self.key, algorithm="RS256", headers={"kid": "1"}
                    )
                }
            return {"keys": [self.jwk]}

        code = secrets.token_urlsafe()
        with patch("oidc.request", side_effect=mock):
            cb = self.a.callback
            for b, s, r in [
                ("other", q["state"], CALLBACK),
                (BROWSER, "other", CALLBACK),
                (BROWSER, q["state"], CALLBACK + "/"),
            ]:
                self.assertRaises(Denied, cb, b, s, code, r)
            key = cb(BROWSER, q["state"], code, CALLBACK)
            self.assertRaises(Denied, cb, BROWSER, q["state"], code, CALLBACK)
            return key

    def test_bad_tokens(self):
        for changes in [
            {"iss": "other"},
            {"aud": "456"},
            {"nonce": "other"},
            {"exp": 1},
            {"id": None},
        ]:
            with self.subTest(changes=changes):
                self.assertRaises(Denied, self.proof, **changes)

    def test_identity(self):
        a = self.a
        p = self.proof("login", sub="subfirst", id=1, preferred_username="chief")
        sid = a.login("", "", CTX, browser=BROWSER, proof=p)
        self.assertEqual(a.current(sid, CTX)["uid"], "first")
        self.assertRaises(Denied, a.login, "", "", CTX, browser=BROWSER, proof=p)
        p = self.proof("login", sub="subfirst", id=2)
        self.assertRaises(Denied, a.login, "", "", CTX, browser=BROWSER, proof=p)

    def test_invites(self):
        a = self.a
        admin = a.login("chief", PW, CTX)
        user = a.login("first", PW, CTX)
        a.invite("first", " @Guest ")
        self.assertIn("уже", a.invite("first", "guest"))
        (r,) = a.list_requests("first")
        ref = r["id"]
        self.assertRaises(Denied, a.issue, "first", ref)
        self.assertRaises(Denied, a.decide, user, CTX, PW, ref, "APPROVED")
        self.assertRaises(Denied, a.decide, admin, CTX, PW, ref, "ACTIVE")
        a.decide(admin, CTX, PW, ref, "APPROVED")
        token = a.issue("first", ref).split("=")[-1]
        self.assertRaises(Denied, a.issue, "first", ref)
        self.assertRaises(
            Denied,
            a.register,
            BROWSER,
            self.proof(preferred_username="other"),
            token,
            "third",
            PW,
        )
        a.register(BROWSER, self.proof(), token, "third", PW)
        self.assertRaises(
            Denied, a.register, BROWSER, self.proof(), token, "fourth", PW
        )
        self.assertEqual(a.row("SELECT count(*) FROM subscriptions")[0], 1)
        a.decide(admin, CTX, PW, ref, "ACTIVE")
        self.assertEqual(
            a.row("SELECT MAX(expires) FROM subscriptions")[0], self.clock + 30 * DAY
        )
        self.assertRaises(Denied, a.decide, admin, CTX, PW, ref, "ACTIVE")
        self.assertEqual(a.row('SELECT role FROM users WHERE login="third"')[0], "USER")

    def test_expiry(self):
        a = self.a
        a.invite("first", "guest")
        ref = a.list_requests("first")[0]["id"]
        a.decide(a.login("chief", PW, CTX), CTX, PW, ref, "APPROVED")
        a.issue("first", ref)
        self.clock += DAY - 1
        a.cleanup()
        self.assertEqual(a.list_requests("first")[0]["status"], "AWAITING_REGISTRATION")
        self.clock += 1
        a.cleanup()
        self.assertEqual(a.list_requests("first")[0]["status"], "EXPIRED")

    def test_session(self):
        a = self.a
        old = a.login("first", PW, CTX)
        key = a.login("FIRST@invalid.test", PW, CTX, old)
        self.assertRaises(Denied, a.current, old, CTX)
        self.assertNotIn("Domain=", cookie(key))
        self.assertTrue(self.hashed.startswith("$argon2id$"))
        self.clock += 899
        a.current(key, context("2001:db8::1", "a", "fp", "456"))
        self.clock += 1
        self.assertRaises(Denied, a.current, key, CTX)

    def test_risk(self):
        a = self.a
        key = a.login("first", PW, CTX)
        self.assertRaises(
            Denied, a.current, key, context("192.0.2.1", "other", "other")
        )
        self.assertRaises(Denied, a.current, key, CTX)
        self.assertEqual(a.row("SELECT COUNT(*) FROM security_events")[0], 1)
        self.clock += 30 * DAY
        a.cleanup()
        self.assertEqual(a.row("SELECT COUNT(*) FROM security_events")[0], 0)

    def test_reset(self):
        a = self.a
        sid = a.login("first", PW, CTX)
        a.request_reset("fake@invalid.test", CTX)
        self.assertFalse(self.mail)
        a.request_reset("first@invalid.test", CTX)
        (token,) = self.mail
        a.recover(token, PW + "1", CTX)
        self.assertRaises(Denied, a.current, sid, CTX)
        self.assertRaises(Denied, a.recover, token, PW, CTX)
        self.assertRaises(Denied, a.login, "first", PW, CTX)
        a.login("first", PW + "1", CTX)

    def test_boundaries(self):
        a = self.a
        req = {
            "op": "queue",
            "session": a.login("first", PW, CTX),
            "origin": ORIGIN,
            "csrf_ok": True,
            "role": "ADMIN",
            "peer": "192.0.2.1",
            "agent": "a",
            "fingerprint": "fp",
            "asn": "123",
        }
        for channel in ("client", "admin"):
            self.assertRaises(Denied, dispatch, a, channel, req)
        self.assertRaises(
            Denied, dispatch, a, "bot", {"op": "queue", "sender": 1, "chat": 1}
        )
        self.assertRaises(
            Denied, dispatch, a, "bot", {"op": "queue", "sender": 2, "chat": 1}
        )
        self.assertEqual(
            dispatch(a, "bot", {"op": "queue", "sender": 2, "chat": 2}), []
        )
        self.assertRaises(
            Denied, dispatch, a, "client", dict(req, op="me", csrf_ok=False)
        )
        self.assertRaises(
            Denied,
            dispatch,
            a,
            "client",
            dict(req, op="me", origin="https://invalid.test"),
        )

    def test_decision_is_single_use(self):
        a = self.a
        a.invite("first", "guest")
        ref = a.list_requests("first")[0]["id"]
        sid = a.login("chief", PW, CTX)

        def grant():
            a.prepare_bot(sid, CTX, PW, ref, "APPROVED")
            return dispatch(a, "bot", {"op": "queue", "sender": 2, "chat": 2})[0][
                "approval"
            ]["token"]

        old = grant()
        a.logout(sid, CTX)
        self.assertRaises(Denied, a.confirm_bot, "chief", old)
        sid = a.login("chief", PW, CTX)
        token = grant()
        self.assertRaises(Denied, a.confirm_bot, "first", token)
        a.confirm_bot("chief", token)
        self.assertRaises(Denied, a.confirm_bot, "chief", token)
        self.assertEqual(a.list_requests("first")[0]["status"], "APPROVED")

    def test_bot(self):
        from adapters import Bot

        sent = []
        bot = Bot(
            lambda method, **data: sent.append(data),
            lambda channel, body: dispatch(self.a, channel, body),
        )
        msg = {"chat": {"type": "private", "id": 1}, "from": {"id": 1}, "text": "guest"}
        bot.handle(
            {
                "callback_query": {
                    "message": msg,
                    "id": "1",
                    "data": "invite",
                    "from": msg["from"],
                }
            }
        )
        bot.handle({"message": msg})
        self.assertIn("направлена", sent[-1]["text"])
        bot.deliver()
        self.assertEqual(sent[-1]["chat_id"], 2)
        n = len(sent)
        bot.deliver()
        self.assertEqual(len(sent), n)

    def test_web(self):
        from adapters import web

        headers = {
            "Host": "lastvn.ru",
            "Origin": ORIGIN,
            "Content-Type": "application/json",
            "X-Forwarded-For": "forged",
        }

        def run(ch, p):
            self.assertEqual(p["peer"], "192.0.2.1")
            return dispatch(self.a, ch, p)

        status, h, body = web(
            "client",
            "POST",
            "/account/",
            headers,
            {},
            json.dumps(
                {"op": "login", "identifier": "first", "password": PW, "role": "ADMIN"}
            ),
            "192.0.2.1",
            run,
        )
        self.assertEqual((status, body), (200, {"ok": True}))
        self.assertIn("HttpOnly", dict(h)["Set-Cookie"])
        self.assertRaises(
            Denied,
            web,
            "client",
            "POST",
            "/account/",
            dict(headers, Origin="https://invalid.test"),
            {},
            "{}",
            "192.0.2.1",
            run,
        )

    def test_recovery_telegram(self):
        a = self.a
        sid = a.login("first", PW, CTX)
        proof = self.proof("recover", id=1, sub="subfirst")
        a.recover(proof, PW + "new", CTX, BROWSER)
        self.assertRaises(Denied, a.current, sid, CTX)
        self.assertRaises(Denied, a.recover, proof, PW, CTX, BROWSER)

    def test_provider_down(self):
        a = self.a
        q = parse_qs(urlsplit(a.begin(BROWSER, "login", CTX)).query)
        with patch("oidc.request", side_effect=TimeoutError()):
            self.assertRaises(
                Denied, a.callback, BROWSER, q["state"][0], "test", CALLBACK
            )
        a.login("first", PW, CTX)

    def test_socket(self):
        import os
        import subprocess
        import sys
        import tempfile
        from pathlib import Path

        from adapters import rpc

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "auth.json").write_text("{}")
            env = dict(
                os.environ,
                RUNTIME_DIRECTORY=tmp,
                STATE_DIRECTORY=tmp,
                CREDENTIALS_DIRECTORY=tmp,
            )
            proc = subprocess.Popen([sys.executable, "-B", "service.py"], env=env)
            try:
                for _ in range(100):
                    if (root / "bot.sock").is_socket():
                        break
                    time.sleep(0.03)
                self.assertEqual(rpc("bot", {"op": "notifications"}, root), [])
                self.assertRaises(Denied, rpc, "admin", {"op": "notifications"}, root)
                self.assertRaises(Denied, rpc, "client", {"op": "notifications"}, root)
            finally:
                proc.terminate()
                proc.wait(timeout=5)

    def test_ip_alone(self):
        a = self.a
        key = a.login("first", PW, CTX)
        a.current(key, CTX)
        for ip in ["2001:db8::4", "203.0.113.1", "192.0.2.1"]:
            a.current(key, context(ip, "a", "fp", "456"))
        self.assertRaises(
            Denied,
            a.current,
            key,
            context("203.0.113.2", "HeadlessChrome", "fp", "456"),
        )

    def test_cancelled(self):
        a = self.a
        a.invite("first", "guest")
        ref = a.list_requests("first")[0]["id"]
        admin = a.login("chief", PW, CTX)
        a.decide(admin, CTX, PW, ref, "APPROVED")
        url = a.issue("first", ref)
        a.decide(admin, CTX, PW, ref, "CANCELLED")
        self.assertRaises(
            Denied, a.register, BROWSER, self.proof(), url.split("=")[-1], "guest", PW
        )
        self.assertEqual(a.row("SELECT COUNT(*) FROM users")[0], 2)

    def test_revocation(self):
        a = self.a
        s1 = a.login("first", PW, CTX)
        s2 = a.login("first", PW, CTX)
        a.logout(s2, CTX, True)
        for key in [s1, s2]:
            self.assertRaises(Denied, a.current, key, CTX)

    def test_race_duplicate_request(self):
        import concurrent.futures
        import tempfile
        import threading
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test.db"
            a = Auth(path)
            self.a.db.backup(a.db)
            barrier = threading.Barrier(2, timeout=4)

            def submit():
                worker = Auth(path)
                try:
                    barrier.wait()
                    return worker.invite("first", "guest")
                finally:
                    worker.db.close()

            try:
                with concurrent.futures.ThreadPoolExecutor(2) as pool:
                    results = [pool.submit(submit) for _ in range(2)]
                    self.assertEqual(
                        sum("направлена" in f.result() for f in results), 1
                    )
                self.assertEqual(len(a.list_requests("first")), 1)
            finally:
                a.db.close()

    def test_throttle_and_retention(self):
        a = self.a
        for _ in range(3):
            a.limit(("example", 3))
        self.assertRaises(Denied, a.limit, ("example", 3))
        self.clock += 60
        a.limit(("example", 3))

    def test_no_mail_transport(self):
        self.a.mailer = None
        self.assertRaises(Denied, self.a.request_reset, "first@invalid.test", CTX)
        self.assertEqual(self.a.row("SELECT COUNT(*) FROM resets")[0], 0)

    def previous(self):
        import sqlite3
        import tempfile
        from pathlib import Path

        from previous import Contacts

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "accounts.db"
        db = sqlite3.connect(path)
        self.addCleanup(db.close)
        db.executescript("""
            CREATE TABLE users(name TEXT PRIMARY KEY,mail TEXT);
            CREATE TABLE telegram(name TEXT PRIMARY KEY,uid INTEGER);
            INSERT INTO users VALUES('returning','old@invalid.test'),('no_contacts',NULL),('other',NULL);
            INSERT INTO telegram VALUES('returning',88),('other',89);
        """)
        self.a.previous = Contacts(path)
        self.addCleanup(self.a.previous.db.close)
        return db

    def test_existing_by_mail(self):
        db = self.previous()
        a = self.a
        self.assertRaises(Denied, a.login, "returning", "1111", CTX)
        self.assertRaises(Denied, a.login, "returning", PW, CTX)
        a.request_reset("OLD@invalid.test", CTX)
        (token,) = self.mail
        a.recover(token, PW, CTX)
        self.assertRaises(Denied, a.recover, token, PW, CTX)
        self.assertEqual(a.current(a.login("returning", PW, CTX), CTX)["role"], "USER")
        self.assertEqual(db.execute("SELECT count(*) FROM users").fetchone()[0], 3)
        self.assertFalse(a.available("name", "NO_CONTACTS"))
        self.assertFalse(a.available("telegram", 89))
        self.assertFalse(a.available("mail", "old@invalid.test"))
        self.assertIsNone(a.row("SELECT * FROM users WHERE login='no_contacts'"))

    def test_previous_address_changed(self):
        db = self.previous()
        self.a.request_reset("old@invalid.test", CTX)
        with db:
            db.execute("UPDATE users SET mail=NULL WHERE name='returning'")
        self.assertRaises(Denied, self.a.recover, self.mail[0], PW, CTX)

    def test_previous_telegram(self):
        self.previous()
        a = self.a
        p = self.proof("recover", id=89, sub="oidc89", preferred_username="chief")
        a.recover(p, PW, CTX, BROWSER)
        uid = a.current(a.login("other", PW, CTX), CTX)["uid"]
        self.assertEqual(
            a.row("SELECT uid FROM user_identities WHERE telegram=89")[0], uid
        )
        self.assertIsNone(a.row("SELECT uid FROM subscriptions WHERE uid=?", uid))
        self.assertRaises(Denied, a.recover, p, PW, CTX, BROWSER)

    def test_mail_confirmation(self):
        from unittest.mock import Mock

        a = self.a
        a.mailer = Mock()
        key = a.login("first", PW, CTX)
        other = a.login("first", PW, CTX)
        a.request_mail(key, CTX, PW, "New@invalid.test")
        address, code = a.mailer.confirm.call_args.args
        self.assertEqual(address, "new@invalid.test")
        self.assertRaises(Denied, a.verify_mail, other, CTX, code)
        self.assertRaises(Denied, a.verify_mail, key, CTX, "wrong")
        a.verify_mail(key, CTX, code)
        self.assertRaises(Denied, a.current, other, CTX)
        self.assertRaises(Denied, a.verify_mail, key, CTX, code)
        a.login(address, PW, CTX)

    def test_gateway(self):
        from email.message import Message

        from gateway import process

        h = Message()
        for name, value in [
            ("Host", "lastvn.ru"),
            ("Origin", ORIGIN),
            ("Content-Type", "application/json"),
            ("X-Real-IP", "192.0.2.1"),
        ]:
            h[name] = value

        def request(body):
            return process(
                "client",
                "POST",
                "/account/",
                h,
                json.dumps(body).encode(),
                lambda c, b: dispatch(self.a, c, b),
            )

        self.assertRaises(
            Denied, request, {"op": "login", "identifier": "first", "password": PW}
        )
        self.assertRaises(Denied, request, {"op": "tgregister"})
        self.assertRaises(Denied, request, {"op": "activate"})
        h["Cookie"] = "__Host-lastvn_session=a; __Host-lastvn_session=b"
        self.assertRaises(Denied, request, {"op": "capabilities"})
        del h["Cookie"]
        h["Origin"] = ORIGIN
        self.assertRaises(Denied, request, {"op": "capabilities"})

    def test_notice_retry(self):
        from unittest.mock import Mock

        from adapters import Bot

        with self.a.db:
            self.a.notify("first", "one")
            self.a.notify("chief", "two")
        send = Mock(side_effect=[OSError(), True, True])
        bot = Bot(send, lambda channel, data: dispatch(self.a, channel, data))
        bot.deliver()
        bot.deliver()
        self.assertEqual(send.call_count, 2)
        self.clock += 30
        bot.deliver()
        self.assertEqual(send.call_count, 3)
        self.assertEqual(self.a.row("SELECT COUNT(*) FROM notices")[0], 0)
        self.assertEqual(self.a.row("SELECT COUNT(*) FROM notification_retry")[0], 0)
