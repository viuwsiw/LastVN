"""Loopback-only checks of packet boundaries, backpressure and cleanup."""
import asyncio
from pathlib import Path
import runpy
import socket
import unittest

pump = runpy.run_path(str(Path(__file__).with_name("ru6-ws.py")))["pump_udp"]


class SlowSocket:
    def __init__(self):
        self.release = asyncio.Event()
        self.entered = asyncio.Event()
        self.delivered = asyncio.Queue()

    async def send_bytes(self, data):
        self.entered.set()
        await self.release.wait()
        self.delivered.put_nowait(data)


class PumpTest(unittest.TestCase):
    def test_order_and_cleanup(self):
        with asyncio.Runner(loop_factory=asyncio.SelectorEventLoop) as runner:
            runner.run(asyncio.wait_for(self.check_packets(), 5))

    async def check_packets(self):
        loop = asyncio.get_running_loop()
        ws = SlowSocket()
        with socket.socket(type=socket.SOCK_DGRAM) as receiver, socket.socket(type=socket.SOCK_DGRAM) as sender:
            receiver.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 262144)
            receiver.bind(("127.0.0.1", 0))
            receiver.setblocking(False)
            sender.connect(receiver.getsockname())
            task = asyncio.create_task(pump(ws, receiver, loop))
            packets = [bytes([n])*1280 for n in range(70)]
            for data in packets:
                sender.send(data)
            await ws.entered.wait()
            await asyncio.sleep(.02)
            self.assertTrue(ws.delivered.empty())
            ws.release.set()
            for data in packets:
                self.assertEqual(await ws.delivered.get(), data)
            await asyncio.sleep(.01)
            sender.send(b"next")
            self.assertEqual(await ws.delivered.get(), b"next")
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            self.assertFalse(loop.remove_reader(receiver.fileno()))


if __name__ == "__main__":
    unittest.main()
