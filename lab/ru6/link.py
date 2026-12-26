"""WG datagrams over a verified synthetic TLS WebSocket. No production endpoints."""
import asyncio
import os
import runpy
import socket
import ssl
import sys
import time
from pathlib import Path

from aiohttp import ClientSession, web

relay = runpy.run_path(str(Path(__file__).resolve().parents[2] / "core-routing/ru6-ws.py"))


async def echo(reader, writer):
    try:
        while packet := await reader.read(65536):
            writer.write(packet)
            await writer.drain()
    finally:
        writer.close()


async def serve(folder):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(folder / "cert", folder / "key")
    app = web.Application()
    app.router.add_get("/wire", relay["server"])
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    await web.TCPSite(runner, "fd12::2", 19450, ssl_context=ctx).start()
    await echo_server()


async def echo_server():
    listener = await asyncio.start_server(echo, "fd13::2", 9090, backlog=256)
    await listener.serve_forever()


async def client(folder):
    ctx = ssl.create_default_context(cafile=str(folder / "cert"))
    async with ClientSession() as session:
        path = relay["PATH"] if os.getenv("PROXY_LAB") else "/wire"
        async with session.ws_connect("wss://[fd12::2]:19450" + path, ssl=ctx,
                                      compress=0, heartbeat=20, max_msg_size=65535) as ws:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.bind(("127.0.0.1", 51878))
                udp.connect(("127.0.0.1", 51877))
                await relay["bridge"](ws, udp)


async def load(profile, mtu, count):
    def cpu():
        fields = Path(f"/proc/{sys.argv[4]}/stat").read_text().rsplit(")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
    data = bytes(range(256)) * 256
    async def one():
        reader, writer = await asyncio.open_connection("fd13::2", 9090)
        try:
            writer.write(data)
            await writer.drain()
            if await reader.readexactly(len(data)) != data:
                raise ValueError("payload mismatch")
        finally:
            writer.close()
            await writer.wait_closed()
    before = cpu()
    start = time.monotonic()
    await asyncio.wait_for(asyncio.gather(*(one() for _ in range(count))), 25)
    elapsed = time.monotonic() - start
    print("RESULT", profile, mtu, count, round(elapsed * 1000, 1),
          round(count * len(data) * 8 / elapsed / 1e6, 2), "Mbps_each",
          "RU_worker_cpu_ms", round((cpu()-before)*1000), flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "echo":
        asyncio.run(echo_server())
    elif sys.argv[1] == "load":
        for clients in (10, 50, 100):
            asyncio.run(load(sys.argv[2], sys.argv[3], clients))
    else:
        asyncio.run({"de": client, "ru": serve}[sys.argv[1]](Path(sys.argv[2])))
