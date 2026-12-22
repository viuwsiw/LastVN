"""Unix-only smoke test of separate HTTP gateways and the Auth worker."""

import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

import gateway  # noqa: F401 - load the same portal modules as the gateway
from service import ORIGIN


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("lastvn.ru")
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(4)
        self.sock.connect(str(self.path))


class Gateway(unittest.TestCase):
    def test_isolation(self):
        with ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            (root / "auth.json").write_text("{}")

            def launch(folder, *args):
                env = dict(
                    os.environ,
                    RUNTIME_DIRECTORY=str(folder),
                    STATE_DIRECTORY=str(root),
                    CREDENTIALS_DIRECTORY=str(root),
                    LASTVN_AUTH_RUN=str(root),
                )
                proc = stack.enter_context(
                    subprocess.Popen([sys.executable, "-B", *args], env=env)
                )
                stack.callback(proc.terminate)

            launch(root, "service.py")
            for channel in ("client", "admin"):
                (root / channel).mkdir()
                launch(root / channel, "gateway.py", channel)
            for _ in range(150):
                if all(
                    (root / p).is_socket()
                    for p in ["bot.sock", "client/http.sock", "admin/http.sock"]
                ):
                    break
                time.sleep(0.03)

            def request(channel, path, op):
                c = UnixHTTP(root / channel / "http.sock")
                try:
                    c.request(
                        "POST",
                        path,
                        json.dumps({"op": op}),
                        headers={
                            "X-Real-IP": "192.0.2.1",
                            "Origin": ORIGIN,
                            "Content-Type": "application/json",
                        },
                    )
                    r = c.getresponse()
                    self.assertEqual(r.getheader("Cache-Control"), "no-store")
                    return r.status, json.loads(r.read())
                finally:
                    c.close()

            self.assertEqual(
                request("client", "/account/", "capabilities"),
                (200, {"mail": False, "telegram": False}),
            )
            for channel, path, op in [
                ("admin", "/account/", "capabilities"),
                ("client", "/admin/api/", "queue"),
                ("admin", "/admin/api/", "queue"),
                ("client", "/account/", "register"),
                ("client", "/account/", "login"),
            ]:
                self.assertEqual(request(channel, path, op)[0], 403)

    def test_public_only(self):
        import portal

        with patch.object(portal, "PUBLIC_ONLY", True):
            for op in (
                "login",
                "register",
                "tgregister",
                "admin",
                "activate",
                "me",
                "auth_key",
            ):
                self.assertRaises(
                    portal.Problem, portal.run, None, {"op": op}, "", "127.0.0.1"
                )
            self.assertIn("ru", portal.run(None, {"op": "status"}, "", "127.0.0.1")[0])
