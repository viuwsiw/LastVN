"""One persistent WSS connection per WireGuard peer, one datagram per binary message."""
import asyncio
import os
import socket
import ssl
import sys

from aiohttp import ClientSession, TCPConnector, WSMsgType, web
from aiohttp.abc import AbstractResolver

RU6 = "2a14:a084:20ad::2"
HOST = "193-233-250-22.sslip.io"
PATH = "/lastvn-wg6"
WG = 51877
LOCAL = 51878


class RUResolver(AbstractResolver):
    async def resolve(self, host, port=0, family=socket.AF_INET6):
        if host != HOST:
            raise OSError("Unexpected relay host")
        return [dict(hostname=host, host=RU6, port=port, family=socket.AF_INET6,
                     proto=socket.IPPROTO_TCP, flags=socket.AI_NUMERICHOST)]

    async def close(self):
        pass


async def pump_udp(ws, udp, loop):
    """Keep the reader registered across bursts, pause under WS backpressure."""
    fd = udp.fileno()
    ready = asyncio.Event()
    watching = False

    def readable():
        nonlocal watching
        if ready.is_set():
            loop.remove_reader(fd)
            watching = False
        ready.set()

    try:
        while True:
            if not watching:
                loop.add_reader(fd, readable)
                watching = True
            await ready.wait()
            ready.clear()
            for _ in range(32):
                try:
                    packet = udp.recv(65535)
                except BlockingIOError:
                    break
                await ws.send_bytes(packet)
    finally:
        if watching:
            loop.remove_reader(fd)


async def bridge(ws, udp, fast=False):
    loop = asyncio.get_running_loop()
    udp.setblocking(False)

    async def upload():
        if fast:
            return await pump_udp(ws, udp, loop)
        while True:
            await ws.send_bytes(await loop.sock_recv(udp, 65535))

    async def download():
        async for message in ws:
            if message.type != WSMsgType.BINARY:
                break
            if fast:
                try:
                    sent = udp.send(message.data)
                except BlockingIOError:
                    pass
                else:
                    if sent != len(message.data):
                        raise OSError("Short UDP send")
                    continue
            await loop.sock_sendall(udp, message.data)

    tasks = [asyncio.create_task(fn()) for fn in (upload, download)]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def server(req):
    ws = web.WebSocketResponse(compress=False, heartbeat=20, max_msg_size=65535)
    await ws.prepare(req)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.connect(("127.0.0.1", WG))
        await bridge(ws, udp, fast=os.environ.get("LASTVN_RU_LOOP") == "burst")
    return ws


async def client():
    connector = TCPConnector(resolver=RUResolver(), family=socket.AF_INET6, ssl=ssl.create_default_context())
    async with ClientSession(connector=connector) as session:
        async with session.ws_connect(f"wss://{HOST}:19450{PATH}", compress=0, heartbeat=20,
                                      max_msg_size=65535) as ws:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.bind(("127.0.0.1", LOCAL))
                udp.connect(("127.0.0.1", WG))
                await bridge(ws, udp)


if __name__ == "__main__":
    if sys.argv[1] == "ru":
        app = web.Application()
        app.router.add_get(PATH, server)
        web.run_app(app, host="127.0.0.1", port=19451, access_log=None)
    else:
        asyncio.run(client())
