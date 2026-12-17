import os
import tempfile
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
import cutover as c
import delivery
import domain
import health
import install
import login_fix
import telegram_bot

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"control"))
import oidc


class Migration(unittest.TestCase):
    def test_origins(self):
        new = c.canonical(login_fix.guard(domain.TLS))
        self.assertNotIn(domain.OLD,new)
        self.assertIn("proxy_set_header Origin $http_origin;",new)
        self.assertEqual(c.canonical(new),new)
        with self.assertRaises(ValueError):
            c.canonical(domain.TLS)

    def test_prepare(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            old = root/"legacy"
            old.write_text(f"server_name {domain.OLD};\n    location ^~ /sub/ {{ return 200; }}\n"+install.API)
            links = root/"links"
            links.write_text("demo\thttps://"+domain.OLD+":19443/sub/"+"a"*32+"\n")
            files = {path:login_fix.subscription_location(login_fix.guard(domain.TLS)).encode()
                     for path in ("main","direct")}
            with patch.object(c,"LINKS",links),patch.object(domain,"SITE",old),patch.object(c,"ADMIN",root/"admin"),patch.object(c,"DROP",root/"env"):
                c.prepare(files,"main","direct")
                self.assertEqual(files[c.DROP],c.ENV)
                self.assertIn(b"return 410;",files[old])
                self.assertEqual(files[links],b"demo\thttps://lastvn.ru/sub/"+b"a"*32+b"\n")

    def test_legacy(self):
        old = f"server_name {domain.OLD};\n    location ^~ /sub/ {{ return 200; }}\n"+install.API
        for text in (old,domain.redirect(old)):
            result = c.retire(text)
            self.assertEqual(c.retire(result), result)
            self.assertIn("/sub/ { return 200; }", result)
            self.assertNotIn("http.sock",result)
            self.assertNotIn("$args",result)
        with self.assertRaises(ValueError):
            c.retire(old.replace("/opt/lastvn-portal","/custom"))

    @patch.dict(os.environ, LASTVN_WEB_IPV4=c.WEB)
    def test_source(self):
        src = (c.WEB,0)
        with patch("smtplib.SMTP_SSL",side_effect=TimeoutError) as implicit, patch("smtplib.SMTP") as starttls:
            with delivery.authenticated(dict(mail="fixture",password="test")):
                pass
            for client in (implicit,starttls):
                self.assertEqual(client.call_args.kwargs["source_address"],src)
        with patch("http.client.HTTPSConnection",side_effect=TimeoutError) as conn:
            for fn,args in ((oidc.request,("/test",)),(telegram_bot.call,("fixture","test"))):
                with self.assertRaises(TimeoutError):
                    fn(*args)
                self.assertEqual(conn.call_args.kwargs["source_address"],src)
        with patch("socket.create_connection",side_effect=TimeoutError) as conn:
            with self.assertRaises(TimeoutError):
                health.probe("de")
            self.assertEqual(conn.call_args.args[0],(c.WEB,443))
            self.assertEqual(conn.call_args.kwargs["source_address"],src)
