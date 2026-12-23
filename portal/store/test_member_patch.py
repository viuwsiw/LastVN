import unittest
from pathlib import Path
import domain
from .member_patch import nginx

SHOP=Path(__file__).with_name('shop.nginx').read_text()
MARKER='    location = / {\n        root /opt/lastvn-portal;'
HTTPS=domain.TLS.replace(MARKER,SHOP+MARKER)
HTTP=domain.HTTP.replace('location / { return 404; }',domain.REDIRECT+'\n    location / { return 404; }')


class HostTests(unittest.TestCase):
    def test_http_and_https(self):
        self.assertEqual((HTTP+HTTPS).count('location = / {'),2)
        # Directive order can differ, but each handler must keep its own policy.
        for value in (HTTPS,HTTP+HTTPS,HTTPS+HTTP):
            updated=nginx(value)
            self.assertEqual(updated.count(SHOP),1)
            self.assertEqual(updated.count(SHOP.replace('= /shop {','= / {').rstrip()),1)
            self.assertIn(MARKER.replace('= / {','= /vpn {'),updated)
            if HTTP in value:
                self.assertIn(HTTP,updated)
            with self.assertRaises(ValueError):
                nginx(updated)

    def test_separate_or_ambiguous_hosts(self):
        for value in (HTTP,HTTPS+HTTPS,HTTPS.replace(SHOP,''),HTTPS.replace(SHOP,SHOP+SHOP),
                      HTTPS.replace('lastvn.ru;', 'unrelated.example;'),HTTPS.replace('shop.html','other.html'),
                      HTTP.replace(domain.REDIRECT,SHOP)+HTTPS.replace(SHOP,'')):
            with self.assertRaises(ValueError):
                nginx(value)
