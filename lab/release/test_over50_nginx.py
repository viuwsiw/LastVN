"""Verify the dedicated DE service and RU path without live client data."""
import os
from pathlib import Path
import socket
import ssl
import subprocess as sp
import sys
import tempfile
import time
import unittest
from unittest.mock import patch, call

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'core-routing'))
import over50_nginx as n

RU = b'''server {
    listen 19450 ssl;
    server_name 193-233-250-22.sslip.io;
    location = /lastvn-wg6 {
        allow 2001:db8::1;
        deny all;
        proxy_pass http://127.0.0.1:19451;
    }
}
'''
WS = '''server {
    server_name 92-243-74-67.sslip.io;
    location = /managed {
        proxy_pass http://127.0.0.1:16201;
        proxy_set_header Upgrade $http_upgrade;
    }
}
'''


def config():
    return dict(inbounds=[dict(protocol='vless', port=16201, listen='127.0.0.1',
                               settings=dict(clients=[dict(id='fixture-id')]),
                               streamSettings=dict(network='ws', wsSettings=dict(path='/managed')))])


class Routes(unittest.TestCase):
    def test_keep_existing(self):
        changed = n.ru_site(RU)
        start = changed.index(b'    location = /lastvn-over50gb')
        end = changed.index(b'    location = /lastvn-wg6')
        self.assertEqual(changed[:start] + changed[end:], RU)
        self.assertIn(b'http://[fd42:4c56:72::3]:11091/lastvn-over50gb;', changed)
        private = n.de_site(config(), WS)
        self.assertIn(b'allow fd42:4c56:72::1/128;', private)
        self.assertIn(b'deny all;', private)
        self.assertIn(b'listen [fd42:4c56:72::3]:11091;', private)
        self.assertIn(b'proxy_pass http://127.0.0.1:16201/managed;', private)
        self.assertIn(b'proxy_set_header Host 92-243-74-67.sslip.io;', private)
        self.assertNotIn(b'fixture-id', private)
        for block in (changed[start:end], private):
            self.assertIn(b'proxy_pass_request_headers off;', block)
            self.assertNotIn(b'$remote_addr', block)
            self.assertNotIn(b'proxy_pass $', block)
        self.assertNotEqual(n.DE_SITE.parent, n.WS_SITE.parent)
        self.assertIn(b'After=wg-quick@lv-ru6.service', n.de_unit())

    def test_reject_unexpected_inputs(self):
        for body in (n.ru_site(RU), RU + RU, RU.replace(b'19450', b'19444'),
                     RU.replace(b'/lastvn-wg6', b'/unknown'), RU.replace(b'.sslip.io', b'.invalid')):
            with self.assertRaises(RuntimeError):
                n.ru_site(body)
        for site in (WS + WS, WS.replace('16201', '19449'), WS.replace('/managed', '/other')):
            with self.assertRaises(RuntimeError):
                n.de_site(config(), site)
        for edit in [dict(protocol='http'), dict(listen='0.0.0.0'), dict(settings=dict(clients=[])),
                     dict(streamSettings=dict(network='ws', wsSettings=dict(path='/bad;\n')))]:
            cfg = config()
            cfg['inbounds'][0].update(edit)
            with self.assertRaises(RuntimeError):
                n.de_site(cfg, WS)

    def test_pinned_verification(self):
        with patch.object(n, 'upgrade', side_effect=[OSError(), None, None, None]) as probe:
            n.verify(True)
            n.verify(False)
            n.verify_internal()
            self.assertEqual(probe.call_args_list, [call(n.PUBLIC6, n.PORT, True),
                                                   call(n.PUBLIC4, n.PORT, True),
                                                   call('127.0.0.1', n.PORT, True),
                                                   call(n.DE, n.INNER_PORT, False)])
        with patch.object(n, 'upgrade', side_effect=ssl.SSLCertVerificationError) as probe:
            with self.assertRaises(ssl.SSLCertVerificationError):
                n.verify(True)
            probe.assert_called_once()

    @unittest.skipUnless(os.getenv('RUNNER_TEMP') and os.geteuid() == 0, 'disposable CI runner only')
    def test_dynamic_user(self):
        # The real namespace pair tests traffic. Exercise unit sandboxing here
        # on loopback with an ephemeral name, port, credential and runtime dir.
        name = f'lv-ov-test-{os.getpid()}'
        path = Path('/run/systemd/system') / (name + '.service')
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as temp:
            temp.bind(('::1', 0))
            port = temp.getsockname()[1]
        with tempfile.TemporaryDirectory() as folder:
            site = Path(folder) / 'test.conf'
            with patch.multiple(n, DE_SITE=site, DE='::1', RU='::1', INNER_PORT=port):
                site.write_bytes(n.de_site(config(), WS))
                site.chmod(0o600)
                unit = n.de_unit().decode().replace('lastvn-over50', name)
                unit = unit.replace('lo lv-ru6', 'lo')
                unit = '\n'.join(line for line in unit.splitlines() if 'wg-quick@' not in line)
            with path.open('x') as out:
                out.write(unit + '\n')
            try:
                n.run('systemctl', 'daemon-reload')
                n.run('systemctl', 'start', path.name)
                for _ in range(50):
                    try:
                        with socket.create_connection(('::1', port), timeout=1) as sock:
                            sock.sendall(b'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n')
                            self.assertIn(b'404', sock.recv(256))
                            return
                    except OSError:
                        time.sleep(.1)
                self.fail('private process did not become ready')
            finally:
                sp.run(['systemctl', 'stop', path.name], timeout=20)
                sp.run(['journalctl', '-u', path.name, '--no-pager', '-n', '12'], timeout=10)
                path.unlink()
                n.run('systemctl', 'daemon-reload')


if __name__ == '__main__':
    unittest.main()
