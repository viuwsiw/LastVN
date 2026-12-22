import sqlite3, sys, time, tempfile, unittest
from unittest.mock import patch, Mock
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
import login_fix as fix
import portal as app
import telegram_login as tg

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "control"))
from oidc import Telegram


class Login(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        data = patch.object(app, "DATA", Path(tmp.name))
        data.start()
        self.addCleanup(data.stop)
        app.init()
        self.db = app.connect()
        self.addCleanup(self.db.close)
        with self.db:
            self.db.execute("INSERT INTO users VALUES('alice',NULL,NULL,NULL,NULL)")
            self.db.execute("INSERT INTO telegram VALUES('alice',123)")
        self.provider = Telegram("123456", "fixture")
        self.provider.verify = Mock(return_value=("sub", 123, "untrusted"))

    def test_bot_login_separation_and_replay(self):
        approval = app.bot_approval
        with patch.multiple(app.tg,username="fixture_bot",token="fixture"), \
                patch.object(approval,"SEND"), patch.object(approval.threading,"Thread"):
            form,browser=approval.begin(app,self.db,dict(login="alice",policy="read-v1"),"test","")
        form["op"]="approval_poll"
        action="auth:y:"+form["request"]
        approval.decide(self.db,456,action)
        self.assertEqual(approval.poll(app,self.db,form,browser),({"state":"wait"},None))
        approval.decide(self.db,123,action)
        self.assertEqual(approval.poll(app,self.db,form,"wrong"),({"state":"expired"},None))
        self.assertTrue(approval.poll(app,self.db,form,browser)[1])
        self.assertFalse(self.db.execute("SELECT 1 FROM tg_admin").fetchone())
        self.assertEqual(approval.poll(app,self.db,form,browser),({"state":"expired"},None))
        self.assertRaises(app.Problem,app.run,self.db,dict(op="tglogin",code="test"),"","test")

    def start(self):
        url, self.browser = tg.begin(
            app, self.db, self.provider, "local", tg.ORIGINS[1]
        )
        self.query = "state=" + parse_qs(urlsplit(url).query)["state"][0] + "&code=one"

    def finish(self):
        return tg.finish(
            app, self.db, self.provider, "local", self.query, self.browser, ""
        )

    def test_browser_and_replay(self):
        self.start()
        cookie = self.browser
        self.browser = "wrong"
        with self.assertRaises(app.Problem):
            self.finish()
        self.browser = cookie
        origin, key = self.finish()
        self.assertEqual(origin, tg.ORIGINS[1])
        row = self.db.execute("SELECT * FROM sessions").fetchone()
        self.assertEqual(row["id"], app.digest(key))
        self.assertTrue(898 < row["expires"] - time.time() <= 900)
        with self.assertRaises(app.Problem):
            self.finish()
        self.start()
        with self.assertRaises(sqlite3.IntegrityError):
            self.finish()
        self.provider.verify.assert_called_once()

    def test_expired_and_unlinked(self):
        self.start()
        with self.db:
            self.db.execute("UPDATE oidc SET expires=0")
        with self.assertRaises(app.Problem):
            self.finish()
        self.provider.verify.assert_not_called()
        self.start()
        self.provider.verify.return_value = ("sub", 456, "alice")
        with self.assertRaises(app.Problem):
            self.finish()
        self.assertIsNone(self.db.execute("SELECT * FROM sessions").fetchone())

    def test_probe(self):
        with (
            patch.dict(app.health.results, {}, clear=True),
            patch.object(
                app.health,
                "probe",
                side_effect=[TimeoutError(), None, OSError(), OSError()],
            ),
            patch("time.sleep"),
        ):
            app.health.sample("de")
            self.assertIs(app.health.snapshot()["de"], True)
            app.health.sample("ru")
            self.assertIs(app.health.snapshot()["ru"], False)
            with patch("time.monotonic", return_value=time.monotonic() + 21):
                self.assertIsNone(app.health.snapshot()["de"])

    def test_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            backup = root / "backup"
            backup.mkdir()
            page = root / "index.html"
            page.write_bytes(b"old")
            new = root / "extra"
            with (
                patch.object(fix, "APP", root),
                patch.object(fix.tempfile, "mkdtemp", return_value=str(backup)),
                patch.object(fix, "activate"),
                patch.object(fix, "verify", side_effect=ValueError()),
                patch("time.sleep"),
            ):
                with self.assertRaises(ValueError):
                    fix.deploy({page: b"new", new: b"extra"}, True)
            self.assertEqual(page.read_bytes(), b"old")
            self.assertFalse(new.exists())


class GlassUpgrade(unittest.TestCase):
    def test_existing_assets_and_classic(self):
        source = (fix.HERE.parent/"lastos-subscriptions.py").read_text()
        current = fix.subscription_page(source)
        self.assertIn('data-ui="glass-subscription"',current)
        old = current.replace("PORTAL_CSS = ", "PORTAL_CSS = 'old' ",1)
        self.assertEqual(fix.subscription_page(old),current)
        with self.assertRaises(ValueError):
            fix.subscription_page(old.replace("def card(", "def card(extra,",1))

    def test_site_links_variant(self):
        import site_links
        current = fix.install.patch((fix.HERE.parent/"lastos-subscriptions.py").read_text())
        old = site_links.patch(current)
        self.assertNotEqual(old,current)
        self.assertEqual(fix.web_subscription(old),current)

    def test_local_renderer_browser_only(self):
        current = fix.install.patch((fix.HERE.parent/"lastos-subscriptions.py").read_text())
        old = current.replace("data-ui=\"glass-subscription\"", "data-ui=\"local\"")
        with self.assertRaises(ValueError):
            fix.subscription_page(old)
        new = fix.web_subscription(old)
        self.assertEqual(fix.web_subscription(new), new)
        self.assertEqual(new.split("profile = branded_profile",1)[1],old.split("profile = branded_profile",1)[1])
        env = {"__name__":"fixture"}
        exec(new,env)
        env.update(CENTRAL_DE=True,DE_ONLY=True)
        args=("demo",10,0,0,"/sub/"+"b"*32)
        self.assertIn(b'data-ui="glass-subscription"',env["_lv_web_card"](*args))
        env["card"]=lambda *args:b"unavailable"
        self.assertEqual(env["_lv_web_card"](*args),b"unavailable")
        for changed in (old.replace("def card(","def card(extra,"),old.replace("self.answer(200, card(","self.answer(201, card(")):
            with self.assertRaises(ValueError):
                fix.web_subscription(changed)

    def test_web_config_preserves_domain_and_guards(self):
        import domain
        for text in (domain.HTTP+domain.TLS,domain.TLS.replace("ssl proxy_protocol","ssl")):
            updated=fix.subscription_location(text)
            if text.startswith(domain.MARK): self.assertTrue(updated.startswith(domain.MARK))
            with patch.object(fix.install,"subscription_js",return_value="new"):
                migrated=fix.subscription_location(updated)
                self.assertIn(fix.subscription_csp(),migrated)
                self.assertEqual(fix.subscription_location(migrated),migrated)
            with self.assertRaises(ValueError):
                fix.subscription_location(updated.replace("proxy_cache off;", "proxy_cache on;"))


    def test_only_known_renderers_change(self):
        renderer = fix.install.renderer()
        source = renderer + "def account_for(): pass"
        self.assertEqual(fix.subscription_page(source), source)
        with self.assertRaises(ValueError):
            fix.subscription_page(source.replace("PORTAL_CSS", "custom"))


class RedirectContract(unittest.TestCase):
    def test_exact_address(self):
        url = ('https://oauth.telegram.org/auth?code_challenge_method=S256&response_type=code'
               '&redirect_uri=https%3A%2F%2Flastvn.ru%2Fauth%2Ftelegram%2Fcallback')
        fix.check_redirect(url)
        for bad in (url.split('&redirect_uri')[0], url + '&redirect_uri=',
                    url.replace('lastvn.ru', 'lastvn.ru:19443'),
                    url.replace('oauth.telegram.org', 'example.org')):
            with self.assertRaises(ValueError):
                fix.check_redirect(bad)


class SmtpSelection(unittest.TestCase):
    def test_select_verified_smtp_only(self):
        with tempfile.TemporaryDirectory() as root:
            drop = Path(root) / '90-postbox.conf'
            smtp = Path(root) / 'smtp.json'
            smtp.write_text('{}')
            drop.write_text(fix.POSTBOX_UNIT)
            with patch.object(fix, 'SMTP', smtp), patch.object(fix, 'MAIL_OVERRIDE', drop), patch('mail_ready.check') as check:
                files = {}
                check.return_value = 'SMTP_UNAVAILABLE'
                fix.prepare_mail(files)
                self.assertEqual(files, {})
                check.return_value = 'SMTP_TLS_AUTH_OK 587'
                fix.prepare_mail(files)
                self.assertNotIn(b'LoadCredential', files[drop])
                self.assertEqual(drop.read_text(), fix.POSTBOX_UNIT)
                drop.write_text('custom')
                untouched = {}
                fix.prepare_mail(untouched)
                self.assertEqual(untouched, {})

    def test_local_repair_only_after_verified_login(self):
        with tempfile.TemporaryDirectory() as root:
            drop = Path(root)/'override'
            with (patch.object(fix,'MAIL_OVERRIDE',drop),patch.object(fix,'SMTP',Path(root)/'missing'),
                  patch.object(sys.stdin,'isatty',return_value=True),
                  patch('builtins.input',return_value='me@example.org'),
                  patch('getpass.getpass',return_value='fixture'),
                  patch('mail_ready.check',side_effect=['MAIL_CONFIG_INCOMPLETE','SMTP_LOGIN_DENIED','MAIL_CONFIG_INCOMPLETE','SMTP_TLS_AUTH_OK 465'])):
                files={}
                fix.prepare_mail(files,repair=True)
                self.assertEqual(files,{})
                fix.prepare_mail(files,repair=True)
                self.assertEqual(files[drop],fix.SMTP_UNIT.encode())
                self.assertIn(fix.PORTAL_SMTP,files)
