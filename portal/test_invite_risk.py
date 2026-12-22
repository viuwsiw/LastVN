import time
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
import portal as a
import invitations as inv
import session_risk as risk


class Policy(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.catalog = {"host": dict(active=True, token="key")}
        self.enterContext(
            patch.multiple(
                a, DATA=Path(tmp.name), OIDC=object(), catalog=lambda: self.catalog
            )
        )
        self.enterContext(
            patch.multiple(
                a.tg, owner=lambda: 1, authorized=lambda app, db, uid: uid == 1
            )
        )
        self.call = self.enterContext(patch.object(a.tg, "call"))
        a.init()
        self.db = a.connect()
        self.addCleanup(self.db.close)
        with self.db:
            self.db.execute(
                "INSERT INTO users VALUES('host',NULL,NULL,NULL,?)", (a.digest("key"),)
            )
            self.db.execute("INSERT INTO telegram VALUES('host',2)")

    def test_incy(self):
        def press(action,uid=2,kind='private'):
            self.call.reset_mock()
            msg = dict(chat=dict(type=kind,id=uid))
            cb = {'from':dict(id=uid),'message':msg,'data':action,'id':'test'}
            a.tg.handle(a,self.db,{'callback_query':cb})
            return self.call.call_args
        url = a.SUB+'key'
        self.assertIn('Подписка INCY',str(press('account')))
        result = press('incy').kwargs
        self.assertTrue(result['protect_content'])
        self.assertNotIn(url,result['text'])
        self.assertEqual(result['reply_markup']['inline_keyboard'][0][0]['copy_text']['text'],url)
        with patch.object(a.tg,'qr_png',return_value=b'png') as qr:
            photo = press('incy_qr')
            qr.assert_called_once_with(url)
            self.assertEqual(photo.args[1],'sendPhoto')
            self.assertTrue(photo.kwargs['protect_content'])
            data,kind = a.tg.photo_form(photo.kwargs)
            self.assertIn(b'image/png',data)
            self.assertIn(b'\r\ntrue\r\n',data)
            qr.side_effect = ImportError()
            self.assertIn('Скопируйте',press('incy_qr').kwargs['text'])
            self.assertIsNone(press('incy',2,'group'))
            self.assertNotIn(url,str(press('incy',3)))
            self.catalog['host']['active']=False
            self.assertNotIn(url,str(press('incy_qr')))
            self.catalog['host'].update(active=True,token='other')
            self.assertNotIn('copy_text',str(press('incy_qr')))
            self.assertEqual(qr.call_count,2)

    def send(self, uid, action):
        self.assertTrue(inv.handle(a, self.db, uid, action, action.startswith("iv:")))
        return self.call.call_args.kwargs["text"]

    def test_compact_list_and_permissions(self):
        for name in ("guest", "second"):
            self.send(2, "/invite " + name)
        self.call.reset_mock()
        self.send(2, "/invites")
        self.call.assert_called_once()
        keyboard = self.call.call_args.kwargs["reply_markup"]["inline_keyboard"]
        self.assertEqual(len(keyboard), 3)
        data = keyboard[0][0]["callback_data"]
        self.assertIn("Отозвать", str(self.send(2, data)) + str(self.call.call_args.kwargs))
        self.assertNotIn("Согласовать", str(self.call.call_args.kwargs))
        review = data.replace("mine", "review")
        self.send(2, review)
        self.assertNotIn("Согласовать", str(self.call.call_args.kwargs))
        self.send(1, review)
        self.assertIn("Согласовать", str(self.call.call_args.kwargs))

    def test_cancel_prompt_and_edit_protected_menu(self):
        self.send(2, "/invite")
        msg = dict(chat=dict(type="private", id=2), has_protected_content=True, message_id=9)
        cb = {"from": {"id": 2}, "message": msg, "data": "account", "id": "test"}
        a.tg.handle(a, self.db, {"callback_query": cb})
        self.assertEqual(self.call.call_args.args[1], "editMessageText")
        self.assertIn("Мой аккаунт", self.call.call_args.kwargs["text"])
        self.assertNotIn("Админ-панель", str(self.call.call_args.kwargs))
        self.assertFalse(self.db.execute("SELECT 1 FROM portal_prompt").fetchone())

    def test_private_limits(self):
        item = self.catalog["host"]
        item.update(rate=500, used=3<<30, uploaded=7<<30, quota=10<<30)
        msg = dict(chat=dict(type="private", id=2), text="/start", **{"from":{"id":2}})
        a.tg.handle(a, self.db, {"message":msg})
        body = self.call.call_args.kwargs
        self.assertIn("500 Мбит/с", body["text"])
        self.assertIn("Осталось · 0,00 ГиБ", body["text"])
        self.assertIn("Обновить лимиты", str(body["reply_markup"]))
        item.update(token="replacement")
        a.tg.handle(a, self.db, {"message":msg})
        self.assertNotIn("500", self.call.call_args.kwargs["text"])

    def test_limit_edges(self):
        item = self.catalog["host"]
        item.update(rate=0, used=None, quota=10<<30)
        def view():
            return a.tg.limits(a, "host", a.digest("key"))
        self.assertIn("Осталось · нет данных", view())
        item.update(used=12<<30, active=False)
        self.assertIn("Осталось · 0,00 ГиБ", view())
        self.assertIn("Доступ отключён", view())
        item.update(quota=0)
        self.assertIn("безлимит", view())
        self.assertNotIn("Осталось", view())

    def invite(self):
        self.send(2, "/invite")
        self.send(2, " @GueSt ")
        self.ref = self.db.execute(
            "SELECT ref FROM portal_invites WHERE target='guest'"
        ).fetchone()[0]
        self.send(1, "iv:approve:" + self.ref)
        return self.send(2, "iv:issue:" + self.ref).split("#invite=")[1]

    def test_registration(self):
        token = self.invite()
        self.assertIn("уже", self.send(2, "/invite guest"))
        with self.db:
            inv.start(a, self.db, "browser", token)
        with self.assertRaises(a.Problem), self.db:
            inv.confirm(a, self.db, "browser", 3, "other")
        with self.db:
            inv.confirm(a, self.db, "browser", 3, "Guest")
        form = {"login": "guest", "password": "valid-test-password"}
        with self.assertRaises(a.Problem):
            inv.register(a, self.db, "other", form)
        _, key = inv.register(a, self.db, "browser", form)
        with self.assertRaises(a.Problem):
            inv.register(a, self.db, "browser", form)
        self.assertIsNone(
            self.db.execute("SELECT binding FROM users WHERE name='guest'").fetchone()[
                0
            ]
        )
        self.assertEqual(
            self.db.execute("SELECT status,token FROM portal_invites").fetchone()[:],
            ("REGISTERED", None),
        )
        self.catalog["guest"] = dict(
            active=True, token="new", quota=0, uploaded=0, used=0, rate=0
        )
        self.send(2, "iv:activate:" + self.ref)
        self.assertNotIn("url", a.run(self.db, {"op": "me"}, key, "ip")[0])
        self.send(1, "iv:activate:" + self.ref)
        self.assertEqual(
            a.run(self.db, {"op": "me"}, key, "ip")[0]["url"], a.SUB + "new"
        )

    def test_expiry(self):
        before = time.time()
        token = self.invite()
        expires = self.db.execute("SELECT expires FROM portal_invites").fetchone()[0]
        self.assertLess(abs(expires - before - 86400), 2)
        with patch.object(time, "time", return_value=expires):
            with self.assertRaises(a.Problem), self.db:
                inv.start(a, self.db, "test", token)

    def test_reissue_cancel(self):
        token = self.invite()
        with self.db:
            inv.start(a, self.db, "old", token)
        new = self.send(2, "iv:issue:" + self.ref).split("#invite=")[1]
        with self.assertRaises(a.Problem), self.db:
            inv.confirm(a, self.db, "old", 3, "guest")
        with self.assertRaises(a.Problem), self.db:
            inv.start(a, self.db, "browser", token)
        self.send(2, "iv:cancel:" + self.ref)
        with self.assertRaises(a.Problem), self.db:
            inv.start(a, self.db, "browser", new)

    def test_forged_decision(self):
        self.send(2, "/invite guest")
        ref = self.db.execute("SELECT ref FROM portal_invites").fetchone()[0]
        self.send(2, "iv:approve:" + ref)
        self.send(3, "iv:cancel:" + ref)
        self.assertEqual(
            self.db.execute("SELECT status FROM portal_invites").fetchone()[0],
            "PENDING",
        )

    def test_risk(self):
        with self.db:
            _, key = a.session(self.db, "host")
        headers = {
            "User-Agent": "browser",
            "Accept-Language": "ru",
            "X-Real-IP": "192.0.2.18",
        }
        proof = risk.bind(self.db, key, headers)
        headers["X-Real-IP"] = "2001:db8::1"
        self.assertTrue(risk.valid(self.db, key, proof, headers))
        self.assertFalse(risk.valid(self.db, key, "", headers))
        self.assertFalse(risk.valid(self.db, key, proof, headers))
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM portal_security").fetchone()[0], 1
        )

    def test_context_change(self):
        with self.db:
            _, key = a.session(self.db, "host")
        proof = risk.bind(
            self.db, key, {"User-Agent": "browser", "Accept-Language": "ru"}
        )
        self.assertFalse(
            risk.valid(
                self.db, key, proof, {"User-Agent": "other", "Accept-Language": "en"}
            )
        )
