import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import phishing as p


def fixture():
    return p.warning.gateway(json.dumps(dict(
        outbounds=[dict(protocol='blackhole',tag='block')],
        routing=dict(rules=[dict(domain=['domain:ru'],outboundTag='ru-v4')])
    )).encode())


class Phishing(unittest.TestCase):
    def test_regional(self):
        when = p.datetime(2026,1,1,tzinfo=p.timezone.utc)
        stamp = 'Thu, 01 Jan 2026 00:00:00 GMT'
        names = [f'test{i}.example.ru' for i in range(10000)]
        raw = '\n'.join(names+['mail.ru','login.gosuslugi.ru','verify.lastvn.ru',
             'sberbank.ru','secure.avito.ru','fake.xn--p1ai','telegram-premium.example',
             'unrelated.example','regexp:.*.ru','0.0.0.0','ru']).encode()
        checksum = (p.hashlib.sha256(raw).hexdigest()+' *phishing-domains-ACTIVE.txt').encode()
        feed = ('# Destroylist - Primary Active | hosts | 10,000 domains | 2026-01-01 00:00 UTC\n'
                + '\n'.join('0.0.0.0 '+x for x in names)).encode()
        def combined(data, sha, date, other, now):
            return p.database_names(data,sha,date,now) | p.destroy_names(other,now)
        self.assertEqual(combined(raw,checksum,stamp,feed,when),
                         set(names) | {'fake.xn--p1ai','telegram-premium.example'})
        for bad in [(raw+b'x',checksum,stamp,feed),(raw,checksum,stamp,feed[:-40]),
                    (raw,checksum,stamp.replace('2026','2025'),feed),
                    (raw,checksum,stamp,feed.replace(b'2026-',b'2025-'))]:
            with self.assertRaises(ValueError):
                combined(*bad,when)

    def test_denied_source(self):
        error = p.urllib.error.HTTPError(p.DATABASE,403,'Forbidden',{},None)
        def fetch(url,*args):
            if url == p.DATABASE:
                raise error
            return b'changed checksum', None
        with (tempfile.TemporaryDirectory() as tmp,
              patch.object(p,'BACK',Path(tmp)/'backup'),
              patch.object(p,'fetch',side_effect=fetch),
              patch.object(p,'parse',return_value=[p.TEST]),
              patch.object(p,'destroy_names',return_value={'new.example.ru'}),
              patch.object(p,'datetime') as clock):
            clock.now.return_value = p.SEED_DATE + p.timedelta(hours=2)
            pending = {}
            hosts = p.download(pending)
            self.assertEqual(set(hosts),p.seed(p.SEED_DATE) | {p.TEST,'new.example.ru'})
            self.assertEqual(len(pending['database']['hosts']),6881)
            p.BACK.mkdir()
            p.save_cache(pending)
            self.assertEqual(p.download(),hosts)
            clock.now.return_value = p.SEED_DATE + p.timedelta(days=8)
            with self.assertRaisesRegex(ValueError,'retaining installed'):
                p.download()

    def test_verified_seed(self):
        with patch.object(p,'fetch',return_value=(p.SOURCE_HASH.encode()+b' *file',None)) as fetch:
            self.assertEqual(len(p.supplement('database',p.SEED_DATE)),6881)
            fetch.assert_called_once_with(p.CHECKSUM,1024)

    def test_exact(self):
        blob = p.geosite(['a.test'])
        self.assertIn(b'\x08\x03\x12\x06a.test',blob)
        original = fixture()
        update = p.configure(original)
        self.assertEqual(update.count(p.REF.encode()),3)
        self.assertEqual(p.unfiltered(update),original)
        with self.assertRaises(ValueError):
            p.unfiltered(update.replace(p.REF.encode(),b'full:test.invalid',1))

    def test_validation(self):
        when = p.datetime(2026,1,1,tzinfo=p.timezone.utc)
        data = ('# Format: domains; version=1\n# Generated: 2026-01-01T00:00:00Z\n'
                '# Entries: 10001\namiprotected.it\n' +
                '\n'.join(f'd{i}.example' for i in range(10000))).encode()
        self.assertEqual(len(p.parse(data,when)),10001)
        for bad in [data[:100], data.replace(b'd1.example',b'lastvn.ru'),
                    data.replace(b'd2.example',b'regexp:.*'),
                    data.replace(b'2026-',b'2025-'),data.replace(b'd1.example',b'd2.example')]:
            with self.assertRaises(ValueError):
                p.parse(bad,when)

    @unittest.skipUnless(os.name=='posix' and os.geteuid()==0,'Linux root snapshot permissions')
    def test_lifecycle(self):
        import de_dual, portal_alt, warning_check
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            gw = root/'gateway.json'
            gw.write_bytes(fixture())
            assets = root/'assets'
            assets.mkdir()
            with (patch.object(p,'ASSETS',assets), patch.object(p,'BACK',root/'backup'),
                  patch.object(p.warning,'GW',gw),patch.object(de_dual,'ready',return_value=True),
                  patch.object(de_dual,'restart') as restart,patch.object(portal_alt,'validate'),
                  patch.object(warning_check,'verify_gateway') as verify,
                  patch.object(p,'download',return_value=[p.TEST,'a.example']) as feed,
                  patch.dict(os.environ)):
                p.install('check')
                self.assertEqual(gw.read_bytes(),fixture())
                p.install('apply')
                p.install('update')
                self.assertEqual(restart.call_count,1)
                previous = (assets/p.FILE).read_bytes()
                feed.return_value = [p.TEST,'b.example']
                verify.side_effect = RuntimeError('failed health check')
                with self.assertRaises(RuntimeError):
                    p.install('update')
                self.assertEqual((assets/p.FILE).read_bytes(),previous)
                verify.side_effect = None
                p.install('update')
                self.assertNotEqual((assets/p.FILE).read_bytes(),previous)
                p.install('rollback')
                self.assertEqual(gw.read_bytes(),fixture())
                self.assertFalse((assets/p.FILE).exists())
