#!/usr/bin/python3
import asyncio
import os
import shutil
import socket
import ssl
import subprocess
import sys
from pathlib import Path

from aiohttp import ClientError, ClientSession, Fingerprint, WSMsgType, web

RU, NL = "193.233.250.22", "213.108.21.54"
PORT, LOCAL = 51873, 51874
DIR = Path("/etc/lastvn-ws")
DEST = Path("/usr/local/sbin/lastvn-dual")
UNIT = "lastvn-ws.service"
DROP = Path("/etc/systemd/system") / (UNIT + ".d") / "dual.conf"


def output(*args):
    return subprocess.check_output(args, text=True).strip()


class Receiver(asyncio.DatagramProtocol):
    def __init__(self, callback):
        self.callback = callback

    def datagram_received(self, data, addr):
        self.callback(data)


async def serve(role):
    loop = asyncio.get_running_loop()
    peer, = output("wg", "show", "lv-ru", "peers").split()
    wg_port = int(output("wg", "show", "lv-ru", "listen-port"))
    own, other = (RU, NL) if role == "ru" else (NL, RU)
    queue = None
    local = None

    def from_direct(data):
        if local is not None:
            local.sendto(data)

    def duplicate(data):
        direct.sendto(data)
        if queue is not None:
            if queue.full():
                queue.get_nowait()
            queue.put_nowait(data)

    async def channel(ws):
        nonlocal queue
        pending = asyncio.Queue(64)
        if queue is not None:
            raise RuntimeError("WSS session already active")
        queue = pending

        async def send():
            while True:
                await ws.send_bytes(await pending.get())

        async def receive():
            async for msg in ws:
                if msg.type == WSMsgType.BINARY and msg.data:
                    local.sendto(msg.data)

        tasks = [asyncio.create_task(fn()) for fn in (send, receive)]
        try:
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
        finally:
            queue = None
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    direct, _ = await loop.create_datagram_endpoint(
        lambda: Receiver(from_direct),
        local_addr=(own, PORT), remote_addr=(other, PORT), family=socket.AF_INET)
    local, _ = await loop.create_datagram_endpoint(
        lambda: Receiver(duplicate), local_addr=("127.0.0.1", LOCAL),
        remote_addr=("127.0.0.1", wg_port), family=socket.AF_INET)
    def activate():
        subprocess.run(["wg","set","lv-ru","peer",peer,"endpoint",f"127.0.0.1:{LOCAL}"],check=True)

    if role == "ru":
        async def handle(req):
            if req.remote != NL:
                raise web.HTTPForbidden()
            if queue is not None:
                raise web.HTTPConflict()
            ws = web.WebSocketResponse(heartbeat=20, compress=False, max_msg_size=65535)
            await ws.prepare(req)
            activate()
            await channel(ws)
            return ws

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(DIR/"cert.pem", DIR/"key.pem")
        app = web.Application()
        app.router.add_get("/dual", handle)
        runner = web.AppRunner(app, access_log=None)
        await runner.setup()
        await web.TCPSite(runner, RU, 51872, ssl_context=ctx).start()
        activate()
        await asyncio.Future()
    else:
        pin = Fingerprint(bytes.fromhex((DIR/"pin").read_text().strip()))
        activate()
        async with ClientSession() as session:
            while True:
                try:
                    async with session.ws_connect(f"https://{RU}:51872/dual", ssl=pin,
                                                  heartbeat=20, compress=0, max_msg_size=65535) as ws:
                        activate()
                        await channel(ws)
                except (ClientError, OSError, asyncio.TimeoutError) as exc:
                    print(type(exc).__name__, file=sys.stderr, flush=True)
                await asyncio.sleep(2)


def system(*args):
    subprocess.run(["systemctl", *args], check=True)


def rollback(role):
    DROP.unlink(missing_ok=True)
    system("daemon-reload")
    if role == "nl":
        subprocess.run(["lastvn-ws","udp"],check=True)
    system("restart",UNIT)


def main():
    role = (DIR/"role").read_text().strip()
    if role not in ("nl","ru"):
        sys.exit("Unknown role")
    if sys.argv[1:] == ["serve"]:
        asyncio.run(serve(role))
    elif sys.argv[1:] == ["install"]:
        if os.geteuid() != 0:
            sys.exit("Run as root")
        if Path(__file__).resolve() != DEST:
            shutil.copyfile(__file__,DEST)
        DEST.chmod(0o755)
        DROP.parent.mkdir(exist_ok=True)
        DROP.write_text("[Unit]\nWants=wg-quick@lv-ru.service\nAfter=wg-quick@lv-ru.service\n[Service]\nExecStart=\nExecStart=/usr/bin/python3 /usr/local/sbin/lastvn-dual serve\n")
        system("daemon-reload")
        try:
            system("restart",UNIT)
        except subprocess.CalledProcessError:
            rollback(role)
            raise
    elif sys.argv[1:] == ["rollback"]:
        rollback(role)
    else:
        sys.exit("install | rollback")


if __name__ == "__main__":
    main()
