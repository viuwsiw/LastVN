import json
import ssl
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import ru_pilot as pilot


class API(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        assert self.path == "/account/"
        assert self.headers["Origin"] == f"https://lastvn.ru:{self.server.server_port}"
        op = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["op"]
        body = json.dumps(
            {
                "status": {"auth": True},
                "auth_key": {"kid": "test", "public": "test"},
                "me": {"screen": "login"},
            }[op]
        ).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    with (
        tempfile.TemporaryDirectory() as d,
        HTTPServer(("127.0.0.1", 0), API) as server,
    ):
        root = Path(d)
        pilot.cert(root)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(root / "cert.pem", root / "key.pem")
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            for trusted in (True, False):
                with tempfile.TemporaryDirectory() as tmp:
                    try:
                        pilot.run(
                            Path(tmp),
                            sys.argv[1],
                            "127.0.0.1",
                            server.server_port,
                            root / "cert.pem" if trusted else Path(tmp) / "cert.pem",
                        )
                    except RuntimeError as err:
                        if trusted or "HTTP 502" not in str(err):
                            raise
                        print("UNTRUSTED_UPSTREAM_REJECTED")
                    else:
                        assert trusted
        finally:
            server.shutdown()
