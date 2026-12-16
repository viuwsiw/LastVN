"""Ephemeral loopback-only RU static site and TLS API smoke test. No system changes."""

import hashlib
import secrets
import json
from pathlib import Path
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import time

HOST = "lastvn.ru"
DE = "92.243.74.67"
PAGE_HASH = "7301ed8a0addb0ced922dfc0b2ef10992b07aa6f3562e16e5105d4e5a452c280"


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def cert(root):
    sp.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=lastvn.ru",
            "-addext",
            "subjectAltName=DNS:lastvn.ru",
            "-out",
            root / "cert.pem",
            "-keyout",
            root / "key.pem",
        ],
        check=True,
        stderr=sp.DEVNULL,
    )


def render(root, listen, address, upstream, ca, token):
    return f"""daemon off;
master_process off;
pid nginx.pid;
error_log stderr error;
events {{ worker_connections 64; }}
http {{
    access_log off;
    server_tokens off;
    client_body_temp_path body;
    proxy_temp_path proxy;
    fastcgi_temp_path fastcgi;
    uwsgi_temp_path uwsgi;
    scgi_temp_path scgi;
    server {{
        listen 127.0.0.1:{listen} ssl;
        server_name lastvn.ru;
        ssl_certificate {root}/cert.pem;
        ssl_certificate_key {root}/key.pem;
        ssl_protocols TLSv1.2 TLSv1.3;
        if ($http_x_pilot != "{token}") {{ return 403; }}
        if ($host != lastvn.ru) {{ return 404; }}
        add_header Cache-Control no-store always;
        add_header X-Frame-Options DENY always;
        add_header Referrer-Policy no-referrer always;
        location = / {{
            root {root};
            try_files /index.html =404;
            default_type text/html;
            charset utf-8;
        }}
        location = /account/ {{
            if ($request_method != POST) {{ return 405; }}
            if ($http_origin != "https://lastvn.ru") {{ return 403; }}
            client_max_body_size 4k;
            proxy_ssl_trusted_certificate {ca};
            proxy_ssl_verify on;
            proxy_ssl_verify_depth 4;
            proxy_ssl_server_name on;
            proxy_ssl_name lastvn.ru;
            proxy_set_header Host lastvn.ru:{upstream};
            proxy_set_header Origin https://lastvn.ru:{upstream};
            proxy_set_header X-Real-IP "";
            proxy_set_header X-Forwarded-For "";
            proxy_set_header Forwarded "";
            proxy_set_header X-Pilot "";
            proxy_connect_timeout 5s;
            proxy_read_timeout 8s;
            proxy_pass https://{address}:{upstream};
        }}
        location / {{ return 404; }}
    }}
}}"""


def run(
    root, nginx, address=DE, upstream=19443, ca="/etc/ssl/certs/ca-certificates.crt"
):
    source = Path(__file__).resolve().parent
    sp.run([sys.executable, "-IB", source / "build.py"], check=True)
    data = (source / "index.html").read_bytes()
    if hashlib.sha256(data).hexdigest() != PAGE_HASH:
        raise RuntimeError("Unexpected build")
    (root / "index.html").write_bytes(data)
    cert(root)
    listen = port()
    cfg = root / "nginx.conf"
    token = secrets.token_hex(24)
    cfg.write_text(render(root, listen, address, upstream, ca, token))
    args = [nginx, "-p", str(root) + "/", "-c", cfg]
    sp.run(args + ["-t", "-q"], check=True)
    child = sp.Popen(args)
    try:
        for i in range(50):
            if child.poll() is not None:
                raise RuntimeError("Pilot exited")
            try:
                socket.create_connection(("127.0.0.1", listen), 0.2).close()
                break
            except OSError:
                time.sleep(0.04)

        def request(path, op=None, origin="https://lastvn.ru", expected=200):
            call = [
                "curl",
                "-q",
                "-H",
                "@-",
                "-sS",
                "--noproxy",
                "*",
                "--max-time",
                "14",
                "--cacert",
                root / "cert.pem",
                "--connect-to",
                f"lastvn.ru:443:127.0.0.1:{listen}",
                "-w",
                "%{http_code}",
            ]
            if op:
                call += [
                    "-H",
                    "Origin: " + origin,
                    "-H",
                    "Content-Type: application/json",
                    "-d",
                    json.dumps({"op": op, "detail": "auth"}),
                ]
            result = sp.check_output(
                call + ["https://lastvn.ru" + path],
                input=f"X-Pilot: {token}\n".encode(),
            )
            if result[-3:] != str(expected).encode():
                raise RuntimeError(f"{path} HTTP {result[-3:].decode()}")
            return result[:-3]

        if request("/") != data:
            raise RuntimeError("Page mismatch")
        request("/account/", "status", "https://invalid.example", 403)
        request("/private", expected=404)
        print("RU_LOCAL_HTML_OK ORIGIN_GUARD_OK", flush=True)
        for op in ("status", "me", "auth_key"):
            result = json.loads(request("/account/", op))
            if not (
                result.get("auth") is True
                if op == "status"
                else result.get("screen") == "login"
                if op == "me"
                else result.get("kid") and result.get("public")
            ):
                raise RuntimeError("API failed " + op)
            print(op, "OK", flush=True)
    finally:
        child.terminate()
        try:
            child.wait(timeout=4)
        except sp.TimeoutExpired:
            child.kill()
            child.wait()
    print("PILOT_OK STOPPED")


if __name__ == "__main__":
    nginx = shutil.which("nginx")
    if not nginx:
        sys.exit("Nginx missing")
    sp.run(["ss", "-Hltpn", "( sport = :443 or sport = :19443 )"], check=True)
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        run(Path(tmp), nginx)
