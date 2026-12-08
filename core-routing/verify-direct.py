"""Check the installed WSS credential and the public IPv4 reached through it."""
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time


def verify(binary, domain, port, user, path, expected):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        local_port = sock.getsockname()[1]
    config = {
        "inbounds": [{"listen": "127.0.0.1", "port": local_port, "protocol": "socks"}],
        "outbounds": [{"protocol": "vless", "settings": {"vnext": [{
            "address": domain, "port": port, "users": [{"id": user, "encryption": "none"}],
        }]}, "streamSettings": {
            "network": "ws", "security": "tls", "tlsSettings": {"serverName": domain},
            "wsSettings": {"path": path, "host": domain},
        }}],
    }
    with tempfile.NamedTemporaryFile(suffix=".json", mode="w") as cfg:
        json.dump(config, cfg)
        cfg.flush()
        client = subprocess.Popen([binary, "run", "-c", cfg.name], stdout=subprocess.DEVNULL)
        try:
            for _ in range(50):
                if client.poll() is not None:
                    raise SystemExit("Тестовый клиент Xray завершился до подключения")
                try:
                    with socket.create_connection(("127.0.0.1", local_port), timeout=.2):
                        break
                except OSError:
                    time.sleep(.1)
            address = subprocess.check_output([
                "curl", "-4fsS", "--max-time", "15", "--noproxy", "",
                "--proxy", f"socks5h://127.0.0.1:{local_port}", "https://api4.ipify.org",
            ], text=True).strip()
            if address != expected:
                raise SystemExit(f"Ожидался выход {expected}, получен {address}")
            print(f"WebSocket TLS OK · выход {address}")
        finally:
            client.terminate()
            client.wait()


if __name__ == "__main__":
    directory = Path("/etc/lastvn-direct-ws")
    domain, port, user, path = (directory / "profile.tsv").read_text().strip().split("\t")
    expected = {"de": "92.243.74.67", "ru": "193.233.250.22"}[(directory / "role").read_text().strip()]
    verify(sys.argv[1], domain, int(port), user, path, expected)
