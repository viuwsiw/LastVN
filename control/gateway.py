"""Private HTTP over Unix sockets. Only a trusted TLS terminator may connect."""

import http.client
import json
import os
import socket
import sys
from http.server import BaseHTTPRequestHandler
from ipaddress import ip_address
from pathlib import Path

from adapters import rpc, web
from auth import COOKIE, Denied, require
from service import ERROR, ORIGIN
from shield import GatewayServer

sys.path.append(str(Path(__file__).resolve().parents[1] / "portal"))
import auth_box

PUBLIC = {"presence", "status", "question", "share_connection", "connection"}
SEALED = {
    "login",
    "bind",
    "register",
    "recover",
    "mail_reset",
    "mail_bind",
    "mail_verify",
    "prepare_bot",
    "decide",
    "manage",
    "plan_bot",
    "admin_device",
    "device",
}


class PublicSocket(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(30)
        self.sock.connect("/run/lastvn-portal/http.sock")


def public(form, ip, agent):
    require(form.get("op") in PUBLIC)
    c = PublicSocket("lastvn.ru")
    try:
        c.request(
            "POST",
            "/account/",
            json.dumps(form).encode(),
            {
                "Origin": ORIGIN,
                "X-Real-IP": ip,
                "User-Agent": agent,
                "Content-Type": "application/json",
            },
        )
        r = c.getresponse()
        require(r.status == 200)
        return json.loads(r.read(65536))
    finally:
        c.close()


def process(
    channel, method, path, headers, raw, call=rpc, external=public, *, shield=None
):
    for name in (
        "Host",
        "Origin",
        "Cookie",
        "Content-Length",
        "Content-Type",
        "X-Real-IP",
        "Sec-Fetch-Site",
    ):
        require(len(headers.get_all(name, [])) <= 1)
    require(headers["Host"] == "lastvn.ru" and not headers.get("Transfer-Encoding"))
    ip = str(ip_address(headers["X-Real-IP"]))
    if channel == "client" and method == "GET" and path.startswith("/sub/"):
        return (
            200,
            [],
            call(
                "client",
                {"op": "profile_fetch", "internal": True, "form": {"token": path[5:]}},
            ),
        )
    cookies = {}
    for part in headers.get("Cookie", "").split(";"):
        name, _, value = part.strip().partition("=")
        if name.startswith("__Host-lastvn"):
            require(name not in cookies)
            cookies[name] = value
    if method == "POST":
        require(path == ("/admin/api/" if channel == "admin" else "/account/"))
        require(
            headers["Origin"] == ORIGIN
            and headers.get("Sec-Fetch-Site", "same-origin") == "same-origin"
        )
        require(headers.get_content_type() == "application/json" and len(raw) <= 8192)
        form = json.loads(raw)
        require(isinstance(form, dict))
        op = form["op"]
        if (
            op in ("auth_key", "sealed")
            and shield
            and not shield.allow(ip, crypto=True)
        ):
            return 429, [], {"error": "Слишком много запросов. Повторите позже."}
        scope = channel + ":" + cookies.get(COOKIE, "")
        if op == "auth_key":
            return 200, [], auth_box.issue(scope)
        if op in PUBLIC and channel == "client":
            info = external(form, ip, headers.get("User-Agent", "")[:512])
            if op == "status" and form.get("detail") == "auth":
                try:
                    caps = call(
                        "client",
                        {
                            "op": "capabilities",
                            "origin": ORIGIN,
                            "csrf_ok": True,
                            "peer": ip,
                            "agent": headers.get("User-Agent", "")[:512],
                            "form": {},
                        },
                    )
                    info["auth"] = isinstance(caps, dict) and "telegram" in caps
                except (OSError, ValueError, Denied):
                    info["auth"] = False
            return 200, [], info
        require(op not in SEALED)
        if op == "sealed":
            form = auth_box.unwrap(form["jwe"], scope, SEALED)
            if "telegram" in form:
                require(form["telegram"] == "yes")
                form["telegram"] = True
            raw = json.dumps(form, ensure_ascii=False).encode()
    return web(channel, method, path, headers, cookies, raw, ip, call)


class Handler(BaseHTTPRequestHandler):
    timeout = 5

    def log_message(self, *args):
        pass

    def handle_api(self):
        try:
            require(len(self.headers.get_all("X-Real-IP", [])) == 1)
            require(len(self.headers.get_all("Content-Length", [])) <= 1)
            require(not self.headers.get_all("Transfer-Encoding"))
            length = int(self.headers.get("Content-Length", "0"))
            require(0 <= length <= 8192)
            if not self.server.shield.allow(self.headers["X-Real-IP"]):
                status, headers, data = (
                    429,
                    [],
                    {"error": "Слишком много запросов. Повторите позже."},
                )
            else:
                raw = self.rfile.read(length)
                require(len(raw) == length)
                status, headers, data = process(
                    self.server.channel,
                    self.command,
                    self.path,
                    self.headers,
                    raw,
                    shield=self.server.shield,
                )
        except (Denied, TypeError, KeyError, ValueError, AttributeError):
            status, headers, data = 403, [], ERROR
        except Exception:  # noqa: BLE001 - prevent disclosure of authentication material
            status, headers, data = 503, [], {"error": "Сервис авторизации не отвечает"}
        body = json.dumps(data, ensure_ascii=False).encode() if status != 303 else b""
        profile = self.path.startswith("/sub/")
        if profile:
            body = data.encode("ascii") if status == 200 else b""
        self.send_response(status)
        if status == 429:
            self.send_header("Retry-After", "2")
        if profile:
            self.send_header("X-Robots-Tag", "noindex, nofollow")
        self.send_header(
            "Content-Type",
            "text/plain" if profile else "application/json; charset=utf-8",
        )
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in headers:
            if k in ("Set-Cookie", "Location"):
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET = handle_api


if __name__ == "__main__":
    channel = sys.argv[1]
    require(channel in ("client", "admin"))
    os.umask(0o007)
    path = Path(os.environ["RUNTIME_DIRECTORY"]) / "http.sock"
    if path.is_socket():
        path.unlink()
    with GatewayServer(str(path), Handler, channel) as server:
        server.serve_forever()
