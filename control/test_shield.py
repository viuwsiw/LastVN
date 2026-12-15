import os
import socket
import tempfile
import threading
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

import gateway
import incidents
from auth import Auth
from shield import GatewayServer, Heartbeat, Shield
from test_gateway import UnixHTTP


class Protection(unittest.TestCase):
    def setUp(self):
        stack = self.stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))

    def test_limit(self):
        s = Shield(lambda: 0)
        for _ in range(30):
            self.assertTrue(s.allow("192.0.2.1"))
        self.assertFalse(s.allow("::ffff:192.0.2.1"))
        self.assertTrue(s.allow("192.0.2.2"))
        for i in range(8):
            self.assertTrue(s.allow(f"2001:db8::{i}", crypto=True))
        self.assertFalse(s.allow("2001:db8::ab", crypto=True))
        s.clock = lambda: 1
        self.assertTrue(s.allow("2001:db8::ab", crypto=True))
        for i in range(5000):
            s.allow(f"2001:db8:{i:x}::1")
        self.assertEqual(len(s.network.entries), 4096)
        self.assertFalse(s.allow("192.0.2.8"))

    def launch(self, channel):
        path = self.root / channel
        srv = self.stack.enter_context(
            GatewayServer(str(path), gateway.Handler, channel)
        )
        srv.shield.clock = lambda: 0
        threading.Thread(target=srv.serve_forever, args=(0.01,), daemon=True).start()
        self.stack.callback(srv.shutdown)
        return srv, path

    def request(self, path):
        client = UnixHTTP(path)
        try:
            client.request(
                "POST",
                "/account/" if path.name == "client" else "/admin/api/",
                b'{"op":"auth_key"}',
                {
                    "Origin": gateway.ORIGIN,
                    "Content-Type": "application/json",
                    "X-Real-IP": "192.0.2.1",
                },
            )
            r = client.getresponse()
            r.read()
            return r.status, r.getheader("Retry-After")
        finally:
            client.close()

    def test_isolation(self):
        srv, client = self.launch("client")
        _, admin = self.launch("admin")
        with patch.object(gateway.auth_box, "issue", return_value={}) as issue:
            for _ in range(8):
                self.assertEqual(self.request(client)[0], 200)
            self.assertEqual(self.request(client), (429, "2"))
            self.assertEqual(issue.call_count, 8)
            self.assertEqual(self.request(admin)[0], 200)
            for _ in range(16):
                self.assertTrue(srv.slots.acquire(timeout=1))
            self.assertEqual(self.request(client), (503, "2"))
            srv.slots.release()
            srv.shield.clock = lambda: 2
            self.assertEqual(self.request(client)[0], 200)

    def test_heartbeat(self):
        path = str(self.root / "notify")
        sock = self.stack.enter_context(
            socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        )
        sock.bind(path)
        sock.settimeout(0.1)
        with patch.dict(os.environ, NOTIFY_SOCKET=path):
            h = Heartbeat()
            h.pulse()
            h.pulse()
            self.assertEqual(sock.recv(100), b"WATCHDOG=1")
            self.assertRaises(TimeoutError, sock.recv, 100)

    def test_alert(self):
        a = Auth(self.root / "test.db")
        self.stack.callback(a.db.close)
        a.now = lambda: 100
        unit = "lastvn-gateway@client.service"
        with a.db:
            for role in ["ADMIN", "USER"]:
                a.db.execute(
                    "INSERT INTO users VALUES(?,?,?,NULL,?)", (role, role, "x", role)
                )
        for _ in range(2):
            incidents.mark(unit, self.root)
            incidents.mark(unit, self.root)
            incidents.drain(a, self.root)
        self.assertEqual(
            [r[0] for r in a.db.execute("SELECT uid FROM notices")], ["ADMIN"]
        )
        self.assertRaises(ValueError, incidents.mark, "unknown", self.root)

    def test_bad_policy_reverts(self):
        import json

        from shield import DEFAULTS, policy

        path = self.root / "client.json"
        with patch.dict(
            os.environ,
            LASTVN_SHIELD_CONFIG=str(self.root),
            STATE_DIRECTORY=str(self.root),
        ):
            self.assertEqual(policy("client"), DEFAULTS)
            good = dict(DEFAULTS, client_burst=18)
            path.write_text(json.dumps(good))
            self.assertEqual(policy("client"), good)
            for raw in (
                "{",
                json.dumps(dict(good, client_rate=True)),
                json.dumps(dict(good, total_rate=1)),
            ):
                path.write_text(raw)
                self.assertEqual(policy("client"), good)
            (self.root / "verified.json").write_text("{}")
            self.assertEqual(policy("client"), DEFAULTS)
