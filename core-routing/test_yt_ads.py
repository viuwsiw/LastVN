import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import yt_ads as yt


def fixture():
    return dict(inbounds=[dict(listen='127.0.0.1', port=16099, protocol='vless',
                               sniffing=dict(enabled=True, destOverride=['http','tls','quic']))],
                outbounds=[dict(tag='direct', protocol='freedom'), dict(tag='block', protocol='blackhole'),
                           dict(tag='ru-v4', protocol='socks')],
                routing=dict(rules=[
                    dict(type='field', domain=['full:unsafe.invalid'], outboundTag='block'),
                    dict(type='field', domain=['domain:youtube.com'], outboundTag='direct'),
                    dict(type='field', domain=['domain:ru'], outboundTag='ru-v4')]))


class Tests(unittest.TestCase):
    def test_roundtrip(self):
        data = yt.transform(json.dumps(fixture()))
        self.assertEqual(yt.transform(data), data)
        cfg = json.loads(data)
        self.assertEqual(cfg['routing']['rules'][1], yt.RULE)
        cfg['routing']['rules'].append({'outboundTag':'later'})
        expected = fixture()
        expected['routing']['rules'].append({'outboundTag':'later'})
        self.assertEqual(json.loads(yt.transform(json.dumps(cfg), True)), expected)

    def test_conflict(self):
        cfg = fixture()
        cfg['routing']['rules'].insert(0, dict(yt.RULE, domain=['domain:youtube.com']))
        for remove in (True, False):
            with self.assertRaises(RuntimeError):
                yt.transform(json.dumps(cfg), remove)

    def test_missing_gateway(self):
        cfg = fixture()
        cfg['inbounds'] = []
        with self.assertRaises(RuntimeError):
            yt.transform(json.dumps(cfg))

    @unittest.skipUnless(os.getenv('TEST_XRAY'), 'set TEST_XRAY for local proxy test')
    def test_local_proxy(self):
        with socket.socket() as dest, socket.socket() as tmp, tempfile.TemporaryDirectory() as d:
            dest.bind(('127.0.0.1', 0))
            dest.listen()
            dest.settimeout(.2)
            stop = threading.Event()

            def echo():
                while not stop.is_set():
                    try:
                        with dest.accept()[0] as c:
                            c.settimeout(1)
                            c.sendall(c.recv(8))
                    except OSError:
                        pass

            tmp.bind(('127.0.0.1', 0))
            addr = tmp.getsockname()
            tmp.close()
            cfg = json.loads(yt.transform(json.dumps(fixture())))
            cfg['inbounds'] = [dict(protocol='socks', listen=addr[0], port=addr[1], settings={})]
            cfg['outbounds'].pop()
            cfg['routing']['rules'].pop()
            cfg['outbounds'][0]['settings'] = dict(redirect='127.0.0.1:%d' % dest.getsockname()[1])
            path = Path(d) / 'config.json'
            path.write_text(json.dumps(cfg))
            proc = subprocess.Popen([os.environ['TEST_XRAY'], 'run', '-c', path], stdout=subprocess.DEVNULL)
            thread = threading.Thread(target=echo)
            thread.start()
            try:
                for _ in range(60):
                    try:
                        socket.create_connection(addr, .2).close()
                        break
                    except OSError:
                        time.sleep(.05)
                for name in ['www.youtube.com','ads.youtube.com','ad.youtube.com','youtube.com',
                             'i.ytimg.com','r1.googlevideo.com','ads.google.com','sub.ads.youtube.com']:
                    with self.subTest(name=name), socket.create_connection(addr, 2) as s:
                        s.sendall(bytes([5,1,0]))
                        self.assertEqual(s.recv(2), bytes([5,0]))
                        s.sendall(bytes([5,1,0,3,len(name)]) + name.encode() + bytes([1,187]))
                        with s.makefile('rb') as stream:
                            reply = stream.read(10)
                            self.assertEqual(reply[:4], bytes([5,0,0,1]))
                            try:
                                s.sendall(b'probe')
                                actual = stream.read(5)
                            except ConnectionResetError:
                                actual = b''
                            self.assertEqual(actual, b'' if name in ('ads.youtube.com','ad.youtube.com')
                                             else b'probe')
            finally:
                stop.set()
                proc.terminate()
                proc.wait(timeout=5)
                thread.join()


if __name__ == '__main__':
    unittest.main()
