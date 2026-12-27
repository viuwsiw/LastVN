"""Fixture for the installed stable_existing handler, with and without ws_rollout."""
import base64
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, quote, unquote, urlsplit
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'core-routing'))
import over50_sub as sub
import ws_rollout

SOURCE = b'''STUB = True
STABLE_APPROVED = []

class Handler(BaseHTTPRequestHandler):
    def get(self, nick, token, profile, location, split=False):
        manually = location.query == "format=profile"
        if not manually and not split:
            try:
                links = decoded_profiles(profile.strip())
                profile = ("#usage: dynamic\\n" + "\\n".join(links) + "\\n").encode()
            except ValueError:
                pass
        if (CENTRAL_DE and not split and not location.query and
                self.headers.get("User-Agent","").lower().startswith("incy/")):
            try:
                digest, candidate = prepare_one(nick, token, profile)
                if digest in STABLE_APPROVED:
                    profile = candidate
            except ValueError:
                pass
        return "application/json" if profile.startswith(b"[") else "text/plain", profile
'''


def decode(body):
    return base64.b64decode(body, validate=True).decode().splitlines()


def array(lines, tail):
    docs = []
    for line in lines:
        u = urlsplit(line)
        q = parse_qs(u.query)
        out = dict(protocol=u.scheme, settings=dict(id=u.username, port=u.port, address=u.hostname),
                   streamSettings=dict(network=q['type'][0], security=q['security'][0],
                                       wsSettings=dict(path=q['path'][0], host=q['host'][0]),
                                       tlsSettings=dict(serverName=q['sni'][0])))
        docs.append(dict(remarks=unquote(u.fragment), outbounds=[out]))
    return docs + [tail]


class Subscription(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.sub = self.root / 'subscription'
        self.policy = self.root / 'policy'
        self.accounts = self.root / 'accounts'
        self.users = {}
        self.enterContext(patch.object(sub, 'TOKENS', self.root / 'tokens'))
        self.enterContext(patch.object(sub, '_xray'))
        self.add('alice', 443)
        self.add('bob', 19443)
        self.api = dict(SUB=self.sub, prepare=self.prepare, fetch=self.fetch, stable_array=array,
                        ordinary=lambda r: (r[0], [s for s in r[1].splitlines() if not s.startswith(b'#')]),
                        pilot=dict(request=lambda token, query: self.fetch(token, query=query)[1]))

    def add(self, name, port):
        token, uid = uuid4().hex, str(uuid4())
        self.users[token] = name, uid
        label = quote('LastVN | 🇩🇪 WebSocket 2 ⚡⚡ (AdBlock YT)')
        link = f'vless://{uid}@de.test:{port}?type=ws&security=tls&sni=de.test&host=de.test&path=/a#{label}'
        (self.root / token).write_bytes(base64.b64encode(link.encode()))
        sub.TOKENS.write_text(''.join(f'{nick} {t}\n' for t, (nick, _) in self.users.items()))
        self.accounts.write_text(json.dumps({nick: dict(active=True, token=t)
                                             for t, (nick, _) in self.users.items()}))
        self.policy.write_text(json.dumps({nick: {} for nick, _ in self.users.values()}))
        return token

    def prepare_one(self, nick, token, body):
        tail = dict(remarks='🇩🇪 LastVN | Stable', outbounds=[dict(settings=dict(id=self.users[token][1]))])
        docs = array([s for s in body.decode().splitlines() if not s.startswith('#')], tail)
        candidate = json.dumps(docs, sort_keys=True, separators=(',', ':')).encode()
        return hashlib.sha256((nick + '\0' + token + '\0').encode() + candidate).hexdigest(), candidate

    def prepare(self):
        approvals, checks = set(), {}
        for token, (name, _) in self.users.items():
            response = self.fetch(token)
            digest, payload = self.prepare_one(name, token, response[1])
            approvals.add(digest)
            checks[token] = (response, payload)
        return approvals, checks

    def fetch(self, token, incy=False, query=''):
        scope = dict(BaseHTTPRequestHandler=object, CENTRAL_DE=True, decoded_profiles=decode,
                     PROFILES=self.root, POLICY=self.policy, prepare_one=self.prepare_one,
                     direct_profile=lambda body: urlsplit(decode(body)[0]))
        exec(self.sub.read_bytes(), scope)
        handler = scope['Handler']()
        handler.headers = {'User-Agent': 'INCY/3.9' if incy else 'default'}
        with patch('pathlib.Path', return_value=self.accounts):
            return handler.get(self.users[token][0], token, (self.root / token).read_bytes(), urlsplit(query))

    def test_roundtrip(self):
        for early in (False, True):
            self.sub.write_bytes(ws_rollout.patch(SOURCE, False) if early else SOURCE)
            before = sub.stable.update(self.sub.read_bytes(), self.prepare()[0])
            self.sub.write_bytes(before)
            old = {t: self.fetch(t, True) for t in self.users}
            after, checks = sub.plan(before, self.api)
            self.assertEqual(len(checks), 2)
            self.sub.write_bytes(after)
            sub.verify(self.api, checks)
            self.assertEqual(after, sub.plan(after, self.api)[0])
            for token, (_, uid) in self.users.items():
                docs = json.loads(self.fetch(token, True)[1])
                self.assertEqual(docs[:-2] + docs[-1:], json.loads(old[token][1]))
                self.assertEqual(docs[-2]['remarks'], sub.TITLE)
                out = docs[-2]['outbounds'][0]
                self.assertEqual(out['settings']['id'], uid)
                self.assertEqual(out['settings']['port'], 19450)
                self.assertEqual(out['streamSettings']['wsSettings']['path'], '/lastvn-over50gb')
                self.assertEqual(out['streamSettings']['tlsSettings']['serverName'], '193-233-250-22.sslip.io')
                self.assertEqual(self.fetch(token)[1].decode().splitlines()[1:],
                                 decode(self.fetch(token, True, '?format=profile')[1]))
            if early:
                self.assertEqual(ws_rollout.patch(ws_rollout.patch(after, True), False), after)

    def test_new_and_blocked(self):
        self.sub.write_bytes(SOURCE)
        self.sub.write_bytes(sub.plan(SOURCE, self.api)[0])
        token = self.add('new', 443)
        self.assertIn(b'OVER50GB', self.fetch(token)[1])
        self.assertNotIn(b'OVER50GB', self.fetch(token, query='?format=other')[1])
        self.policy.write_text('{"new":{"blocked":true}}')
        self.assertNotIn(b'OVER50GB', self.fetch(token)[1])
        self.policy.write_text('{"new":{}}')
        self.accounts.write_text('{"new":{"active":false}}')
        self.assertNotIn(b'OVER50GB', self.fetch(token)[1])

    def test_guards(self):
        with self.assertRaises(RuntimeError):
            sub._patch(SOURCE.replace(sub.GATE, b''))
        token = next(iter(self.users))
        line = decode((self.root / token).read_bytes())
        with self.assertRaises(ValueError):
            sub._over50_link(line, str(uuid4()))
        with self.assertRaises(ValueError):
            sub._over50_link([line[0].replace(':443?', ':19450?')], self.users[token][1])


if __name__ == '__main__':
    unittest.main()
