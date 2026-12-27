"""Run as root only on an isolated Linux test host. All writes are temporary."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'core-routing'))
import link_release
import wss_profile as p

BASE = (link_release.HERE / 'ru6-ws.py').read_bytes()
SITE = (Path(__file__).resolve().parents[1] / 'ru6/nginx.conf').read_bytes()


class Profile(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for name in ('BRIDGE', 'SITE', 'DROP'):
            self.enterContext(patch.object(p, name, Path(tmp.name) / name))
        p.BRIDGE.write_bytes(BASE)
        p.BRIDGE.chmod(0o755)
        p.SITE.write_bytes(SITE)
        p.SITE.chmod(0o600)
        self.old = {p.RMEM: '212992', p.WMEM: '4096 32768 4194304'}
        self.params = self.old.copy()
        self.enterContext(patch.object(p, 'run', self.run_command))
        self.reload = self.enterContext(patch.object(p, 'reload_nginx'))
        self.restart = self.enterContext(patch.object(p, 'restart'))
        self.de = False

    def run_command(self, *args):
        if args[:2] == ('sysctl', '-n'):
            return self.params[args[2]].replace(' ', '\t')
        if args[:2] == ('sysctl', '-w'):
            key, value = args[2].split('=')
            self.params[key] = value
            return ''
        if args[:2] == ('systemctl', 'is-active'):
            return 'active'
        if args[:4] == ('systemctl', 'show', '-p', 'ExecStart'):
            return f'/usr/bin/python3 {p.BRIDGE} {"de" if self.de else "ru"} ;'
        if args[:4] == ('systemctl', 'show', '-p', 'MainPID'):
            return '811'
        if args[0] == 'ss':
            return ('ESTAB 0 0 127.0.0.1:51878 127.0.0.1:51877 '
                    'users:(("python3",pid=811,fd=8)) skmem:(r0,rb2097152,t0)')
        if args[0] == 'wg':
            return 'peer\t127.0.0.1:51878'
        if args == ('nginx', '-t', '-q'):
            return ''
        self.fail(args)

    def test_roundtrip_ru(self):
        state = json.loads(json.dumps(p.plan(False)))
        self.assertFalse(p.DROP.exists())
        self.assertEqual(self.params, self.old)
        p.apply(state)
        p.verify_active(state)
        self.assertEqual(self.params, {p.RMEM: '1048576', p.WMEM: '4096 32768 16777216'})
        self.assertIn(b'SO_RCVBUF, 1048576', p.BRIDGE.read_bytes())
        self.assertNotIn(b'RCVBUFFORCE', p.BRIDGE.read_bytes())
        self.assertIn(b'proxy_buffer_size 64k;', p.SITE.read_bytes())
        self.assertEqual(p.nginx(p.SITE.read_bytes()), p.SITE.read_bytes())
        self.assertIn('net.core.rmem_max = 1048576', p.DROP.read_text())
        self.assertEqual(p.BRIDGE.stat().st_mode & 0o777, 0o755)
        self.assertEqual(p.SITE.stat().st_mode & 0o777, 0o600)
        with patch.object(p, 'udp_ready', return_value=False):
            with self.assertRaisesRegex(RuntimeError, 'CHECK_UDP_BUFFER'):
                p.verify_active(state)
        p.restore(state)
        self.assertFalse(p.DROP.exists())
        self.assertEqual(p.SITE.read_bytes(), SITE)
        self.assertEqual(p.BRIDGE.read_bytes(), BASE)
        self.assertEqual(self.params, self.old)

    def test_de_preserves_larger_and_reconnect(self):
        self.de = True
        old = link_release.bridge(BASE)
        p.BRIDGE.write_bytes(old)
        self.params = {p.RMEM: '8388608', p.WMEM: '4096 65536 67108864'}
        snapshot = self.params.copy()
        plan = p.plan(True)
        p.apply(plan)
        p.verify_active(plan)
        self.assertIn(b'reconnect(client)', p.BRIDGE.read_bytes())
        self.assertEqual(self.params, snapshot)
        self.assertFalse(p.DROP.exists())
        p.restore(plan)
        self.assertEqual(p.BRIDGE.read_bytes(), old)
        self.reload.assert_not_called()

    def test_partial_apply_and_restore_retry(self):
        state = p.plan(False)
        self.reload.side_effect = [OSError('test'), None, None]
        with self.assertRaises(OSError):
            p.apply(state)
        self.assertEqual(p.BRIDGE.read_bytes(), BASE)
        self.restart.side_effect = [OSError('test'), None]
        with self.assertRaisesRegex(RuntimeError, 'INCOMPLETE restart'):
            p.restore(state)
        p.restore(state)
        self.assertEqual(self.restart.call_count, 2)
        self.assertEqual(self.params, self.old)
        self.assertEqual(p.SITE.read_bytes(), SITE)

    def test_boot_autotune_does_not_invalidate_active_profile(self):
        state = p.plan(False)
        p.apply(state)
        self.params[p.WMEM] = '4096 32768 67108864'
        p.verify_active(state)
        self.params[p.WMEM] = '4096 32768 4194304'
        with self.assertRaisesRegex(RuntimeError, 'PARAMETER_CHANGED'):
            p.verify_active(state)

    def test_preserve_later_edits(self):
        state = p.plan(False)
        p.apply(state)
        edited = p.SITE.read_bytes() + b'# updated by admin\n'
        p.SITE.write_bytes(edited)
        self.params[p.RMEM] = '8388608'
        with self.assertRaisesRegex(RuntimeError, 'INCOMPLETE site net.core.rmem_max'):
            p.restore(state)
        self.assertEqual(p.SITE.read_bytes(), edited)
        self.assertEqual(self.params[p.RMEM], '8388608')
        self.assertEqual(self.params[p.WMEM], self.old[p.WMEM])
        self.assertEqual(p.BRIDGE.read_bytes(), BASE)
        self.assertFalse(p.DROP.exists())

    def test_reject_custom_inputs(self):
        for body in (SITE + SITE, SITE.replace(b'19451', b'19449'),
                     SITE.replace(b'proxy_read_timeout', b'proxy_buffers 4 128k;\nproxy_read_timeout')):
            with self.assertRaises(RuntimeError):
                p.nginx(body)
        for de in (False, True):
            with self.assertRaisesRegex(RuntimeError, 'CUSTOM'):
                p.relay(BASE + b'# local', de)
        p.DROP.symlink_to(p.SITE)
        with self.assertRaisesRegex(RuntimeError, 'UNSAFE_FILE'):
            p.plan(False)


if __name__ == '__main__':
    unittest.main()
