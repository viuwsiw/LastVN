import hashlib
from pathlib import Path
import tempfile
import unittest
import harden as h

SITE="""server {
    listen 19443 ssl;
    location ^~ /sub/ {
        access_log off;
        add_header Cache-Control no-store always;
        proxy_pass http://unix:/run/lastvn-subscription/http.sock:;
    }
    location / { return 404; }
}
"""


class Security(unittest.TestCase):
    def test_https(self):
        new=h.nginx(SITE)
        self.assertEqual(new,h.nginx(new))
        self.assertEqual(new.count('add_header Cache-Control'),1)
        self.assertIn('limit_req_status 429;',new)
        self.assertRaises(ValueError,h.nginx,SITE.replace(' ssl;',';'))

    def test_legacy(self):
        text='    location /logs/ { autoindex off; }\n    location /sub/ {\n        try_files $uri =404;\n    }'
        self.assertEqual(h.legacy(text).count('return 404'),2)
        self.assertEqual(h.legacy(text),h.legacy(h.legacy(text)))

    def test_cli(self):
        text=(h.ROOT/'lastvn.sh').read_text()
        self.assertNotIn('install-release.sh',text)
        self.assertNotIn('http://$SERVER_IP:$SUB_PORT/sub',text)
        self.assertNotIn('chmod 644 "$CONFIG"',text)
        self.assertEqual(h.writer(text),h.writer(h.writer(text)))

    def test_deadline(self):
        import json
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            token='a'*32
            (root/'tokens').write_text('demo '+token)
            source=(h.ROOT/'lastos-subscriptions.py').read_text()
            source=source[source.index('def account_for('):source.index('def counters(')]
            env=dict(TOKENS=root/'tokens',json=json,Path=lambda _:root/'expiry',secrets=__import__('secrets'))
            exec(source,env)
            account=env['account_for']
            self.assertEqual(account(token),'demo')
            self.assertIsNone(account('b'*32))
            (root/'expiry').write_text(json.dumps({hashlib.sha256(token.encode()).hexdigest():1}))
            self.assertIsNone(account(token))


if __name__=='__main__':
    unittest.main()
