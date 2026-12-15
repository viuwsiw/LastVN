"""Loopback-only Xray integration with two independent LastOS meters."""

import asyncio
import json
import os
import runpy
import socket
import sqlite3
import tempfile
import unittest
import uuid
from pathlib import Path

from auth import Auth, Denied
from nodes import confirm, snapshot
from reconcile import Agent, Handler, alias


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


async def echo(reader, writer):
    try:
        # Read the lab's forwarded VLESS header (fixed synthetic IPv4 destination).
        await reader.readexactly(26)
        writer.write(b"\x00\x00")
        while chunk := await reader.read(1024):
            writer.write(chunk)
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError):
        pass
    finally:
        writer.close()


@unittest.skipUnless(os.getenv("XRAY"), "Set XRAY to the local test binary")
class Live(unittest.IsolatedAsyncioTestCase):
    async def server(self, callback):
        s = await asyncio.start_server(callback, "127.0.0.1", 0)
        self.addAsyncCleanup(s.wait_closed)
        self.addCleanup(s.close)
        return s.sockets[0].getsockname()[1]

    async def test_device_removal(self):
        await self.exercise_node("DE")

    async def test_ru_lease(self):
        await self.exercise_node("RU")

    async def exercise_node(self, region):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        a = Auth(Path(root.name) / "synthetic.db")
        self.addCleanup(a.db.close)
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.executescript(
            "CREATE TABLE usage(nick,bytes);CREATE TABLE usage_upload(nick,bytes);"
        )
        Meter = runpy.run_path(
            str(Path(__file__).resolve().parents[1] / "lastos-limits.py")
        )["Meter"]
        Meter.connection.__globals__["GATEWAY_PORT"] = await self.server(echo)
        api, listener = port(), port()
        config = {
            "api": {
                "tag": "api",
                "listen": f"127.0.0.1:{api}",
                "services": ["HandlerService"],
            },
            "inbounds": [
                {
                    "protocol": "vless",
                    "listen": "127.0.0.1",
                    "port": listener,
                    "tag": "lab",
                    "settings": {"decryption": "none", "clients": []},
                }
            ],
            "outbounds": [{"protocol": "blackhole", "tag": "deny"}],
            "routing": {"rules": []},
        }
        meters = {}
        with a.db:
            a.db.execute("INSERT INTO users VALUES('u','test','-',NULL,'USER')")
            a.db.execute(
                "INSERT INTO subscriptions VALUES('u','ACTIVE',?)", (a.now() + 600,)
            )
            for slot in (1, 2):
                uid = str(uuid.uuid4())
                name = alias(uid)
                a.db.execute("INSERT INTO devices VALUES(?,'u','test',?)", (uid, slot))
                a.db.execute(
                    "INSERT INTO device_credentials VALUES(?,?,?)",
                    (uid, uid, str(uuid.uuid4())),
                )
                m = meters[uid] = Meter(
                    name, {"quota": 0, "mbps": 1500, "blocked": True}, db
                )
                target = await self.server(m.connection)
                m.listener_port = target
                config["routing"]["rules"].append(
                    {"user": [name], "inboundTag": ["lab"], "outboundTag": name}
                )
                config["outbounds"].append(
                    {
                        "tag": name,
                        "protocol": "vless",
                        "settings": {
                            "vnext": [
                                {
                                    "address": "127.0.0.1",
                                    "port": target,
                                    "users": [
                                        {"id": str(uuid.uuid4()), "encryption": "none"}
                                    ],
                                }
                            ]
                        },
                    }
                )
        f = Path(root.name) / "config.json"
        f.write_text(json.dumps(config))
        binary = os.environ["XRAY"]
        proc = await asyncio.create_subprocess_exec(
            binary,
            "run",
            "-c",
            str(f),
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        self.addAsyncCleanup(proc.wait)
        self.addCleanup(lambda: proc.terminate() if proc.returncode is None else None)
        handler = Handler(binary, api, config, {"lab": {}})
        for _ in range(50):
            self.assertIsNone(proc.returncode)
            try:
                _, w = await asyncio.open_connection("127.0.0.1", api)
                w.close()
                break
            except OSError:
                await asyncio.sleep(0.05)
        else:
            self.fail("Xray unavailable")
        key = os.urandom(32)
        node = Agent(db, region, key, handler, meters, backup_dir=Path(root.name))
        if region == "RU":
            self.addCleanup(node.policy.close)
        packet = snapshot(a, region, key, 60)
        proof = await node.sync(packet)
        self.assertEqual(snapshot(a, region, key, 60), packet)
        confirm(a, region, key, packet, proof)
        self.assertRaises(Denied, confirm, a, region, key, packet, bytes(32))

        if region == "RU":
            self.assertEqual(node.cache.path.read_bytes(), packet)
            for uid in meters:
                node.block(uid)
            await handler.reconcile(set())
            node = Agent(db, region, key, handler, meters, backup_dir=Path(root.name))
            self.addCleanup(node.policy.close)
            await node.sync()

        async def dial(uid):
            r, w = await asyncio.open_connection("127.0.0.1", listener)
            self.addCleanup(w.close)
            w.write(
                b"\x00"
                + uuid.UUID(uid).bytes
                + b"\x00\x01\x01\xbb\x01\xc0\x00\x02\x01hello"
            )
            self.assertEqual(
                await asyncio.wait_for(r.readexactly(7), 2), b"\x00\x00hello"
            )
            return r, w

        first, second = meters
        r1, _ = await dial(first)
        r2, w2 = await dial(second)
        with a.db:
            a.db.execute("DELETE FROM devices WHERE id=?", (first,))
        newer = snapshot(a, region, key, 60)
        confirm(a, region, key, newer, await node.sync(newer))
        self.assertEqual(await asyncio.wait_for(r1.read(1), 2), b"")
        self.assertEqual(await handler.users("lab"), {second})
        with self.assertRaises(Denied):
            await node.sync(packet)
        w2.write(b"intact")
        self.assertEqual(await asyncio.wait_for(r2.readexactly(6), 2), b"intact")
        # No subsequent control-plane calls. Local expiry alone must stop the flow.
        await node.sync(snapshot(a, region, key, 3))
        self.assertEqual(await asyncio.wait_for(r2.read(1), 4), b"")
        self.assertTrue(meters[second].blocked)
