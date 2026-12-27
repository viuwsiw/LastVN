import asyncio
import json
from pathlib import Path
import socket
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'core-routing'))
import wss_probe as probe


def metrics(up=100, down=100, latency_up=20, latency_down=100):
    return dict(de_ru_mbps=up, ru_de_mbps=down,
                de_ru_p95_ms=latency_up, ru_de_p95_ms=latency_down)


def loopback(addr, port):
    sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setblocking(False)
    sock.bind((addr, port))
    return sock


class Bench(unittest.TestCase):
    def test_thresholds(self):
        self.assertTrue(probe.accept(metrics(), metrics(110, 90, 30, 120)))
        self.assertTrue(probe.accept(metrics(), metrics(90, 110)))
        for bad in (metrics(109, 109), metrics(130, 89), metrics(89, 180),
                    metrics(140, 140, 30.1), metrics(140, 140, 20, 120.1)):
            self.assertFalse(probe.accept(metrics(), bad))
        for value in (float('nan'), float('inf'), -1, 0):
            with self.assertRaisesRegex(RuntimeError, 'INVALID_PROBE_RESULT'):
                probe.accept(metrics(), metrics(value))

    def test_integrity(self):
        async def run():
            r = asyncio.StreamReader()
            r.feed_data(bytes(len(probe.BLOCK)))
            with self.assertRaisesRegex(RuntimeError, 'PROBE_CONTENT_MISMATCH'):
                await probe._payload(r, None, False)
        asyncio.run(run())

    def test_loopback_and_phase_budget(self):
        async def run():
            with loopback('::1', 0) as sock:
                port = sock.getsockname()[1]
            with patch.multiple(probe, RU='::1', DE='::1', PORT=port, bind=loopback,
                                check_mss=lambda *_: None, PING_INTERVAL=0, BLOCKS=32):
                for label in ('BASE', 'TEST'):
                    async with probe.serving():
                        result = await probe.measure(label)
                        self.assertEqual(set(metrics()), set(result))
                        json.dumps(result, allow_nan=False)
                        for mode in (b'P', b'U', b'D', b'?'):
                            with self.assertRaises((EOFError, OSError)):
                                async with probe._connect(mode):
                                    self.fail('unexpected extra stream')
                async with probe.serving():
                    r, w = await asyncio.open_connection('::1', port)
                    w.write(b'U')
                    await probe.expect(r, b'R')
                try:
                    self.assertEqual(await asyncio.wait_for(r.read(1), 2), b'')
                except ConnectionResetError:
                    pass
                finally:
                    w.close()
                with patch.object(probe, 'DE', '::2'):
                    async with probe.serving():
                        r, w = await asyncio.open_connection('::1', port)
                        try:
                            self.assertEqual(await asyncio.wait_for(r.read(1), 2), b'')
                        finally:
                            w.close()
        asyncio.run(run())


if __name__ == '__main__':
    unittest.main()
