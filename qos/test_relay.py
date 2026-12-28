"""Exercise the actual LastOS socket pair on ephemeral loopback ports."""
import asyncio
from pathlib import Path
import runpy
import socket
import sqlite3
import unittest
from unittest.mock import patch


class Relay(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        code = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'lastos-limits.py'))
        self.db = sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.db.execute('CREATE TABLE usage(nick TEXT PRIMARY KEY,bytes INTEGER)')
        self.db.execute(code['UPLOAD_SCHEMA'])
        self.m = code['Meter']('test', dict(mbps=0, quota=0), self.db)
        self.incoming = asyncio.Queue()
        self.inputs = asyncio.Queue()
        original = self.m.connection

        async def capture(reader, writer):
            self.inputs.put_nowait(reader)
            await original(reader, writer)

        self.m.connection = capture
        gateway = await self.enterAsyncContext(await asyncio.start_server(
            lambda r, w: self.incoming.put_nowait((r, w)), '127.0.0.1', 0))
        code['open_gateway'].__globals__['GATEWAY_PORT'] = gateway.sockets[0].getsockname()[1]
        server = await self.enterAsyncContext(await code['listen_meter'](self.m, 0))
        self.port = server.sockets[0].getsockname()[1]

    async def connect(self):
        client = await asyncio.open_connection('127.0.0.1', self.port)
        self.addCleanup(client[1].close)
        self.reader = await self.inputs.get()
        gateway = await self.incoming.get()
        self.addCleanup(gateway[1].close)
        while not self.reader.ready:
            await asyncio.sleep(.001)
        return *client, *gateway

    async def test_credit_is_shared_bounded_and_directional(self):
        self.m.apply(dict(quota=0,mbps=8))
        async with asyncio.timeout(3):
            cr,cw,gr,gw = await self.connect()
            self.assertFalse(self.m.immediate(2001,False))
            self.assertTrue(self.m.immediate(1950,False))
            self.assertTrue(self.m.immediate(1950,True))
            async with self.m.locks[0]:
                self.assertFalse(self.m.immediate(1,False))
            await self.connect()
            self.m.next_send[0] = asyncio.get_running_loop().time()+.001
            self.assertFalse(self.m.immediate(1500,False))
            self.assertTrue(self.m.immediate(1,True))
            gw.write(b'x'*160000)
            started = asyncio.get_running_loop().time()
            self.assertEqual(await cr.readexactly(160000),b'x'*160000)
            self.assertGreater(asyncio.get_running_loop().time()-started,.147)
            self.assertEqual(self.m.used,160000)

    async def test_real_parallel_connections_share_rate(self):
        async with asyncio.timeout(5):
            streams = [await self.connect() for _ in range(4)]
            self.m.apply(dict(quota=0,mbps=80))
            start = asyncio.get_running_loop().time()
            for cr,cw,gr,gw in streams:
                gw.write(b'x'*500000)
            data = await asyncio.gather(*(cr.readexactly(500000) for cr,_,_,_ in streams))
            self.assertGreaterEqual(asyncio.get_running_loop().time()-start,.195)
            self.assertTrue(all(b==b'x'*500000 for b in data))
            self.assertEqual(self.m.used,2000000)

    async def test_high_rate_batch_has_one_budget(self):
        self.m.apply(dict(quota=0,mbps=2000))
        # No sockets needed. Control elapsed time on one event loop.
        with patch.object(self.m,'connections',set(range(4))), patch.object(
                asyncio.get_running_loop(),'time',return_value=10.):
            self.assertTrue(self.m.immediate(250000,False))
            self.assertFalse(self.m.immediate(260000,False))
            self.m.next_send[0] = 9.
            self.assertTrue(all(self.m.immediate(250000,False) for _ in range(7)))
            self.assertFalse(self.m.immediate(260000,False))
            self.assertTrue(self.m.immediate(200000,True))
        self.m.apply(dict(quota=0,mbps=10000))
        self.m.next_send[0] = 9.
        with patch.object(self.m,'connections',set(range(32))), patch.object(
                asyncio.get_running_loop(),'time',return_value=10.):
            self.assertFalse(self.m.immediate(2097153,False))

    async def test_gigabit_parallel_rate_cap(self):
        async with asyncio.timeout(12):
            streams = [await self.connect() for _ in range(4)]
            self.m.apply(dict(quota=0,mbps=1000))
            start = asyncio.get_running_loop().time()
            for cr,cw,gr,gw in streams:
                gw.write(b'x'*4000000)
            await asyncio.gather(*(cr.readexactly(4000000) for cr,_,_,_ in streams))
            self.assertGreaterEqual(asyncio.get_running_loop().time()-start,.124)
            self.assertEqual(self.m.used,16000000)

    async def test_quota_fast_path_stops_before_final_byte(self):
        self.m.apply(dict(quota=100,mbps=0))
        self.assertTrue(self.m.immediate(99,True))
        self.assertFalse(self.m.immediate(100,False))
        self.m.uploaded = 50
        self.assertFalse(self.m.immediate(50,False))
        self.assertFalse(self.m.immediate(51,True))

    async def test_order_and_backpressure(self):
        async with asyncio.timeout(12):
            cr, cw, gr, gw = await self.connect()
            relay = self.reader.peer[1]
            relay.get_extra_info('socket').setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 32768)
            relay.transport.set_write_buffer_limits(high=32768, low=8192)
            data = b''.join(i.to_bytes(4, 'big') * 4096 for i in range(512))
            cw.write(data)
            # Delay reading until the relay has to queue part of this stream.
            while not self.reader._paused:
                await asyncio.sleep(.001)
            self.assertLess(self.m.uploaded, len(data))
            self.assertFalse(self.reader.ready)
            self.assertEqual(await gr.readexactly(len(data)), data)
            await cw.drain()
            gw.write(data)
            self.assertEqual(await cr.readexactly(len(data)), data)
            await gw.drain()
            self.assertEqual((self.m.uploaded, self.m.used), (len(data), len(data)))

    async def test_half_close(self):
        async with asyncio.timeout(5):
            for remote_first in (True, False):
                cr, cw, gr, gw = await self.connect()
                if remote_first:
                    cr, cw, gr, gw = gr, gw, cr, cw
                cw.write(b'first')
                cw.write_eof()
                self.assertEqual(await gr.read(), b'first')
                gw.write(b'response')
                gw.write_eof()
                self.assertEqual(await cr.read(), b'response')
            self.assertEqual((self.m.uploaded, self.m.used), (13, 13))

    async def test_live_quota_and_resume(self):
        async with asyncio.timeout(5):
            cr, cw, gr, gw = await self.connect()
            cw.write(b'ax')
            self.assertEqual(await gr.readexactly(2), b'ax')
            self.m.apply(dict(quota=9, mbps=0))
            gw.write(b'hi')
            self.assertEqual(await cr.readexactly(2), b'hi')
            self.m.apply(dict(quota=0, mbps=0))
            cw.write(b'bc')
            self.assertEqual(await gr.readexactly(2), b'bc')
            self.m.apply(dict(quota=9, mbps=0))
            gw.write(b'123456789')
            self.assertEqual(await cr.read(), b'123')
            self.assertEqual((self.m.uploaded, self.m.used), (4, 5))
            self.assertEqual((self.m.saved_uploaded, self.m.saved), (4, 5))
            self.m.apply(dict(quota=0, mbps=0))
            _, cw, gr, _ = await self.connect()
            cw.write(b'z')
            self.assertEqual(await gr.readexactly(1), b'z')
            self.assertEqual(self.m.uploaded, 5)

    async def test_block_during_read(self):
        async with asyncio.timeout(5):
            cr, cw, gr, gw = await self.connect()
            self.m.apply(dict(quota=0, mbps=0, blocked=True))
            cw.write(b'denied')
            gw.write(b'denied')
            for stream in (cr, gr):
                try:
                    self.assertEqual(await stream.read(), b'')
                except ConnectionResetError:
                    pass
            denied, writer = await asyncio.open_connection('127.0.0.1', self.port)
            self.addCleanup(writer.close)
            await self.inputs.get()
            self.assertEqual(await denied.read(), b'')
            self.assertTrue(self.incoming.empty())
            self.assertEqual((self.m.uploaded, self.m.used), (0, 0))
            self.m.apply(dict(quota=0, mbps=0))
            cr, _, _, gw = await self.connect()
            gw.write(b'ok')
            self.assertEqual(await cr.readexactly(2), b'ok')
            self.assertEqual((self.m.uploaded, self.m.used), (0, 2))


if __name__ == '__main__':
    unittest.main()
