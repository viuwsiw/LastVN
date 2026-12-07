#!/usr/bin/python3
import asyncio
import hashlib
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys

RU = "193.233.250.22"
NL = "213.108.21.54"
PORT = 51872
DIR = Path("/etc/lastvn-ws")
CLI = Path("/usr/local/sbin/lastvn-ws")
UNIT = "lastvn-ws.service"


def run(*args):
    subprocess.run(args, check=True)


def fingerprint():
    der = ssl.PEM_cert_to_DER_cert((DIR / "cert.pem").read_text())
    return hashlib.sha256(der).hexdigest()


async def bridge(ws, sock):
    from aiohttp import WSMsgType
    loop = asyncio.get_running_loop()

    async def upload():
        while True:
            data = await loop.sock_recv(sock, 65535)
            await ws.send_bytes(data)

    async def download():
        async for message in ws:
            if message.type != WSMsgType.BINARY:
                break
            await loop.sock_sendall(sock, message.data)

    tasks = [asyncio.create_task(fn()) for fn in (upload, download)]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


def udp():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    return sock


def server():
    from aiohttp import web
    async def handle(req):
        if req.remote != NL:
            raise web.HTTPForbidden()
        ws = web.WebSocketResponse(heartbeat=20, compress=False, max_msg_size=65535)
        await ws.prepare(req)
        with udp() as sock:
            sock.connect(("127.0.0.1", 51871))
            await bridge(ws, sock)
        return ws
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(DIR / "cert.pem", DIR / "key.pem")
    app = web.Application()
    app.router.add_get("/wireguard", handle)
    web.run_app(app, host=RU, port=PORT, ssl_context=ctx, access_log=None)


async def client():
    import aiohttp
    pin = aiohttp.Fingerprint(bytes.fromhex((DIR / "pin").read_text().strip()))
    async with aiohttp.ClientSession() as session:
        while True:
            try:
                local_port = int(subprocess.check_output(["wg","show","lv-ru","listen-port"]))
                async with session.ws_connect(f"https://{RU}:{PORT}/wireguard", ssl=pin,
                                              heartbeat=20, compress=0, max_msg_size=65535) as ws:
                    with udp() as sock:
                        sock.bind(("127.0.0.1",PORT))
                        sock.connect(("127.0.0.1",local_port))
                        await bridge(ws,sock)
            except (OSError, aiohttp.ClientError, subprocess.CalledProcessError, asyncio.TimeoutError) as exc:
                print(type(exc).__name__, file=sys.stderr, flush=True)
            await asyncio.sleep(2)


def install(role):
    if role not in ("ru","nl"):
        raise ValueError("Укажи ru или nl")
    run("wg","show","lv-ru","listen-port")
    try:
        import aiohttp
    except ImportError:
        run("apt-get","install","-y","python3-aiohttp")
    DIR.mkdir(mode=0o700,exist_ok=True)
    if role == "ru":
        if not (DIR / "cert.pem").exists():
            run("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","825","-subj",
                "/CN=LastVN-RU","-keyout",DIR/"key.pem","-out",DIR/"cert.pem")
        print("SHA256 RU:", fingerprint(), flush=True)
    else:
        pin = input("Вставь SHA256 RU: ").strip().lower()
        if len(pin)!=64 or len(bytes.fromhex(pin))!=32:
            raise ValueError("Нужны 64 шестнадцатеричные цифры")
        (DIR/"pin").write_text(pin)
    if Path(__file__).resolve()!=CLI:
        shutil.copyfile(__file__,CLI)
    CLI.chmod(0o755)
    (DIR/"role").write_text(role)
    Path("/etc/systemd/system", UNIT).write_text(
        "[Unit]\nDescription=LastVN WebSocket transport\nAfter=network-online.target wg-quick@lv-ru.service\n"
        "[Service]\nExecStart=/usr/local/sbin/lastvn-ws serve\nRestart=always\nRestartSec=2\n"
        "NoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\n[Install]\nWantedBy=multi-user.target\n")
    run("systemctl","daemon-reload")
    run("systemctl","enable",UNIT)
    run("systemctl","restart",UNIT)


def switch(mode):
    if (DIR/"role").read_text()!="nl":
        raise ValueError("Переключение выполняется на NL")
    peers = subprocess.check_output(["wg","show","lv-ru","peers"],text=True).split()
    if len(peers)!=1:
        raise ValueError("Ожидался один peer")
    if mode=="ws":
        ready = subprocess.check_output(["ss","-H","-uanp"],text=True)
        if not any(f"127.0.0.1:{PORT} " in line and "pid="+subprocess.check_output(
                ["systemctl","show","-p","MainPID","--value",UNIT],text=True).strip()+"," in line for line in ready.splitlines()):
            raise ValueError("WSS ещё не подключён. Проверь TCP 51872 на RU и отпечаток сертификата.")
    endpoint = f"127.0.0.1:{PORT}" if mode=="ws" else RU+":51871"
    run("wg","set","lv-ru","peer",peers[0],"endpoint",endpoint)


if __name__=="__main__":
    os.umask(0o077)
    args=sys.argv[1:]
    if len(args)==2 and args[0]=="install":
        install(args[1])
    elif args==["serve"]:
        if (DIR/"role").read_text()=="ru":
            server()
        else:
            asyncio.run(client())
    elif args in (["ws"],["udp"]):
        switch(args[0])
    else:
        sys.exit("install ru | install nl | ws | udp")
