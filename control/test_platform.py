import base64
import json
import os
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidTag

import nodes
import rollout
import subscriptions as s
from auth import DAY, Auth, Denied
from service import dispatch


class Platform(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        a = self.a = Auth(self.root / "test.db")
        self.addCleanup(a.db.close)
        self.t = 1800000000
        a.now = lambda: self.t
        with a.db:
            for uid in ("owner", "other", "admin"):
                a.db.execute(
                    "INSERT INTO users VALUES(?,?,?,NULL,?)",
                    (uid, uid, "-", "ADMIN" if uid == "admin" else "USER"),
                )
                a.db.execute(
                    "INSERT INTO subscriptions VALUES(?,'ACTIVE',?)",
                    (uid, self.t + DAY * 10),
                )
            a.db.execute(
                "INSERT INTO sessions(sid,uid,expires) VALUES('sid','admin',?)",
                (self.t + 900,),
            )
            a.db.execute("INSERT INTO user_identities VALUES('admin','admin',21)")

    def enroll(self):
        return s.device(self.a, "owner", {"verb": "enroll"})["link"].split("=")[1]

    def claim(self):
        return s.device(
            self.a, "owner", {"verb": "claim", "token": self.enroll(), "label": "Phone"}
        )["link"].split("/")[-1]

    def change(self, verb):
        return s.change(self.a, "admin", {"uid": "owner", "days": 30, "verb": verb})

    def test_slots(self):
        self.claim()
        self.claim()
        token = self.enroll()

        def race(i):
            a = Auth(self.a.path)
            a.now = lambda: self.t
            try:
                s.device(a, "owner", {"verb": "claim", "token": token, "label": str(i)})
                return 1
            except Denied:
                return 0
            finally:
                a.db.close()

        with ThreadPoolExecutor(4) as pool:
            self.assertEqual(sum(pool.map(race, range(8))), 1)
        self.assertRaises(Denied, self.enroll)
        s.device(self.a, "owner", {"verb": "reset"})
        self.assertEqual(s.view(self.a, "owner")["devices"], [])

    def test_ownership(self):
        token = self.enroll()
        f = {"verb": "claim", "token": token, "label": "tablet"}
        self.assertRaises(Denied, s.device, self.a, "other", f)
        self.t += 300
        self.assertRaises(Denied, s.device, self.a, "owner", f)
        old = self.claim()
        device = s.view(self.a, "owner")["devices"][0]["id"]
        self.assertRaises(
            Denied, s.device, self.a, "other", {"verb": "remove", "id": device}
        )
        new = s.device(self.a, "owner", {"verb": "rotate", "id": device})["link"].split(
            "/"
        )[-1]
        self.assertRaises(Denied, s.credential, self.a, old)
        self.assertTrue(s.credential(self.a, new))

    def test_profile(self):
        token = self.claim()
        payload = {"op": "profile_fetch", "internal": True, "form": {"token": token}}
        with patch.dict(os.environ, CREDENTIALS_DIRECTORY=str(self.root)):
            (self.root / "profiles.json").write_text(
                json.dumps(["vless://{uuid}@vpn.example.test:443?security=tls"])
            )
            self.assertIn(
                s.credential(self.a, token),
                base64.b64decode(dispatch(self.a, "client", payload)).decode(),
            )
            self.change("pause")
            self.assertRaises(Denied, dispatch, self.a, "client", payload)

    def test_approval(self):
        self.assertRaises(Denied, s.overview, self.a, "owner")
        ref = s.change(
            self.a, "admin", {"uid": "owner", "days": 5, "verb": "extend"}, sid="sid"
        )
        data = {"op": "approve_plan", "sender": 21, "chat": 21, "form": {"grant": ref}}
        self.assertEqual(dispatch(self.a, "bot", data)["expires"], self.t + 15 * DAY)
        self.assertRaises(Denied, dispatch, self.a, "bot", data)

    def test_lifecycle(self):
        token = self.claim()
        for op in ("pause", "block_paused", "unblock_paused"):
            self.change(op)
            self.assertRaises(Denied, s.credential, self.a, token)
        self.change("resume")
        self.assertTrue(s.credential(self.a, token))
        self.t += DAY * 10
        self.assertRaises(Denied, s.credential, self.a, token)
        self.assertEqual(self.change("extend")["expires"], self.t + 30 * DAY)

    def test_notices(self):
        start = self.t
        for i in [7, 3, 1, 0]:
            self.t = start + (10 - i) * DAY
            s.tick(self.a)
            s.tick(self.a)
        self.assertEqual(
            self.a.row("SELECT count(*) FROM notices WHERE uid='owner'")[0], 4
        )

    def test_sync(self):
        token = self.claim()
        uuid = s.credential(self.a, token)
        caches = {}
        for n in ("DE", "RU"):
            db = sqlite3.connect(":memory:")
            self.addCleanup(db.close)
            key = os.urandom(32)
            p = nodes.snapshot(self.a, n, key, 120)
            caches[n] = (db, key, p)
            self.assertRaises(
                InvalidTag,
                nodes.accept,
                db,
                n,
                key,
                p[:-1] + bytes([p[-1] ^ 1]),
                self.t,
            )
            for _ in range(2):
                nodes.acknowledge(self.a, n, *nodes.accept(db, n, key, p, self.t))
            policy = nodes.allowed(db, n, self.t)
            self.assertIn(uuid, policy)
            config = {
                "inbounds": [
                    {
                        "protocol": "vless",
                        "tag": "dedicated",
                        "settings": {"clients": []},
                    }
                ]
            }
            self.assertEqual(
                nodes.render(config, {"dedicated": {}}, policy)["inbounds"][0][
                    "settings"
                ]["clients"][0]["id"],
                uuid,
            )
            self.assertFalse(nodes.allowed(db, n, self.t + 120))
        self.change("block")
        for n, (db, key, p) in caches.items():
            nodes.accept(db, n, key, nodes.snapshot(self.a, n, key, 120), self.t)
            self.assertFalse(nodes.allowed(db, n, self.t))
            self.assertRaises(Denied, nodes.accept, db, n, key, p, self.t)

    def test_distribution(self):
        for count in (1, 2, 3):
            samples = [
                (d, "DE", "owner", i, 2000)
                for i in range(count)
                for d in ("up", "down")
            ]
            self.assertEqual(
                set(nodes.allocate(samples, {"DE": 3000}).values()), {2000 / count}
            )
        samples = [("up", "DE", "owner", "one", 100)] * 100 + [
            ("up", "RU", "owner", "one", 2000),
            ("up", "DE", "owner", "two", 10),
        ]
        result = nodes.allocate(samples, {"DE": 2000, "RU": 200})
        self.assertEqual(sum(result.values()), 2000)
        self.assertEqual(result["up", "RU", "owner", "one"], 200)
        self.assertEqual(
            set(
                nodes.allocate(
                    [("up", "DE", u, 1, 1800) for u in "ab"], {"DE": 1000}
                ).values()
            ),
            {500},
        )

    def test_rehearsal(self):
        key = os.urandom(32)
        self.change("pause")
        blob = rollout.backup(self.a.db, key)
        self.assertRaises(InvalidTag, rollout.restore, blob, os.urandom(32))
        db = rollout.restore(blob, key)
        self.addCleanup(db.close)
        self.assertRaises(Denied, rollout.assign_once, db, ["owner"], self.t)
        ids = ["owner", "other", "admin"]
        self.assertEqual(rollout.assign_once(db, ids, self.t), 3)
        self.assertEqual(rollout.assign_once(db, ids, self.t + 3600), 0)
        self.assertEqual(
            db.execute("SELECT DISTINCT expires FROM subscriptions").fetchall(),
            [(self.t + 30 * DAY,)],
        )
        self.assertEqual(
            db.execute("SELECT status FROM subscriptions WHERE uid='owner'").fetchone()[
                0
            ],
            "PAUSED",
        )
        self.assertEqual(self.a.row("SELECT COUNT(*) FROM rollout")[0], 0)

    def test_stats(self):
        uuid = s.credential(self.a, self.claim())
        for n in ("DE", "RU"):
            s.record(self.a, n, self.t, [(uuid, True, 100, 200, 300)])
            s.record(self.a, n, self.t - 1, [(uuid, False, 0, 0, 0)])

        def stats():
            return s.view(self.a, "owner")["devices"][0]["stats"]

        self.assertEqual(stats()["total"], 600)
        self.assertEqual(stats()["up"], 200)
        self.t += 16
        self.assertIsNone(stats()["online"])
        self.assertRaises(Denied, s.operations, self.a, "other")
