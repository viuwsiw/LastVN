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
    def test_only_known_css_changes(self):
        renderer = fix.install.renderer()
        css = (fix.HERE / 'guide.css').read_text() + '\n' + (fix.HERE / 'personal.css').read_text()
        old = css.split('\n/* LastVN Glass */')[0]
        self.assertNotEqual(old, css)
        previous = renderer.replace(repr(css), repr(old))
        self.assertNotEqual(previous, renderer)
        self.assertEqual(fix.subscription_css(previous), renderer)
        self.assertEqual(fix.subscription_css(renderer), renderer)
        earlier = renderer.replace(repr(css), repr(css.split('\n/* LastVN workspace */')[0]))
        earlier = earlier.replace(repr(fix.install.subscription_js()), repr(fix.install.subscription_js(False)))
        self.assertEqual(fix.subscription_css(earlier), renderer)
        with self.assertRaises(ValueError):
            fix.subscription_css(earlier.replace(repr(fix.install.subscription_js(False)), "'custom'"))
        with self.assertRaises(ValueError):
            fix.subscription_css(previous.replace(repr(old), "'custom'"))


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
