import asyncio
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch, call

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'core-routing'))
import link_release as r
import link_pace as p


class TestDeployment(unittest.TestCase):
    def test_exact_template(self):
        old = (r.HERE / 'ru6-ws.py').read_bytes()
        new = r.bridge(old)
        self.assertIn(b'asyncio.run(reconnect(client))', new)
        self.assertIn(b'ssl=ssl.create_default_context()', new)
        self.assertEqual(new, r.bridge(new))
        with self.assertRaisesRegex(RuntimeError, 'CUSTOM_BRIDGE'):
            r.bridge(old + b'#local')

    def test_backoff(self):
        async def run():
            from aiohttp import ClientSSLError
            failure = ClientSSLError(None, OSError())
            with patch('asyncio.sleep') as wait, patch('random.uniform', return_value=1):
                async def once():
                    if wait.call_count < 7:
                        raise ConnectionResetError
                    raise failure

                with self.assertRaises(ClientSSLError):
                    await r.reconnect(once)
                self.assertEqual(wait.call_args_list, [call(v) for v in (.25, .5, 1, 2, 4, 5, 5)])
        asyncio.run(run())

    def test_direct_only(self):
        opts = dict(domainStrategy='ForceIP', happyEyeballs=r.de_dual.RACE.copy())
        cfg = {'outbounds': [dict(tag='direct', protocol='freedom', streamSettings=dict(sockopt=opts)),
                             dict(tag='ru-v4', protocol='socks')], 'routing': {'rules': ['keep']}}
        def data():
            return json.dumps(cfg).encode()
        new = r.race(data())
        opts['happyEyeballs']['tryDelayMs'] = 75
        self.assertEqual(json.loads(new), cfg)
        self.assertEqual(new, r.race(new))
        for value in (None, {}, dict(r.de_dual.RACE, tryDelayMs=400)):
            opts['happyEyeballs'] = value
            self.assertEqual(r.race(data()), data())

    def test_backup_later_edit_and_failed_restart(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'test'
            path.write_bytes(b'old')
            changes = {path: (b'old', b'new')}
            with (patch.object(r, 'BACK', Path(folder) / 'backup'), patch.object(r, 'BRIDGE', path),
                  patch.object(r, 'UNITS', {path: 'bridge'}), patch.object(r, 'healthy', return_value=True),
                  patch.object(r, 'reload_unit', side_effect=[RuntimeError('test'), None, None, None])):
                r.backup(changes)
                with self.assertRaisesRegex(RuntimeError, 'test'):
                    r.commit(changes)
                self.assertEqual(path.read_bytes(), b'old')
                r.commit(changes)
                path.write_bytes(b'edited')
                with self.assertRaisesRegex(RuntimeError, 'LATER_CHANGE'):
                    r.restore_plan()
                path.write_bytes(b'new')
                r.deploy('rollback')
                self.assertEqual(path.read_bytes(), b'old')

    def test_rate(self):
        a = p.Sample(120, 80, [100] * 15)
        b = p.Sample(122, 85, [50] * 15)
        self.assertEqual(p.target([a, b]), 141)
        self.assertTrue(p.improved([a, a, a], [b, b], 138))
        self.assertFalse(p.improved([a, a, a], [a, a], 138))
        for bad in (b._replace(upload=60), b._replace(burst=40),
                    b._replace(delays=[1]), b._replace(delays=[140]*20)):
            self.assertFalse(p.improved([a, a, a], [bad, bad], 138))
        self.assertFalse(p.improved([a, a, a._replace(upload=250)], [b, b], 138))

    def test_link_failure(self):
        base = p.Sample(110, 75, [100] * 20)
        with (patch.object(p, 'verify'), patch.object(p, 'installed', return_value=None),
              patch.object(p, 'queues', return_value=[dict(kind='noqueue', root=True)]),
              patch.object(p, 'sample', side_effect=[base, base, TimeoutError]),
              patch.object(p, 'shape'), patch.object(p, 'reset') as reset, patch.object(p, 'persist') as save):
            with self.assertRaises(TimeoutError):
                p.trial()
            reset.assert_called_once()
            save.assert_not_called()


if __name__ == '__main__':
    unittest.main()
