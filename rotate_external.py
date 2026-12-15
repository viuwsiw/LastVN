"""Rotate only the two shared DE subscription entries, without restarting services."""

import fcntl
import getpass
import http.client
import os
from pathlib import Path
import re
import socket
import sys
import tempfile
from urllib.parse import parse_qs, quote, urlsplit
import uuid
import warnings

TARGET = Path("/etc/lastvn-de-external.txt")
TOKENS = Path("/usr/local/etc/xray/lastvn.tokens")
SOCK = "/run/lastvn-subscription/http.sock"
BACKUPS = "/root"
EXPECTED = (
    ("vless", "87.242.103.201", "reality", "yandex.ru"),
    ("trojan", "46.254.19.83", "tls", "node4.colorglad.com"),
)


def profile(raw, idx):
    scheme, host, security, sni = EXPECTED[idx]
    value = raw.strip().replace(r"\://", "://", 1).partition("#")[0]
    if not re.fullmatch(r"[!-~]{1,2048}", value):
        raise ValueError
    url = urlsplit(value)
    if (
        url.scheme != scheme
        or url.path
        or not url.username
        or url.netloc != f"{url.username}@{host}:8443"
    ):
        raise ValueError
    q = parse_qs(url.query, strict_parsing=True, keep_blank_values=True)
    expected = dict(type=["tcp"], security=[security], fp=["firefox"], sni=[sni])
    if idx == 0:
        if str(uuid.UUID(url.username)) != url.username:
            raise ValueError
        expected.update(flow=["xtls-rprx-vision"])
        if not re.fullmatch(
            r"[A-Za-z0-9_-]{43}", q.pop("pbk", [""])[0]
        ) or not re.fullmatch(r"[0-9a-f]{16}", q.pop("sid", [""])[0]):
            raise ValueError
    else:
        if not re.fullmatch(r"[a-zA-Z0-9_-]{16,128}", url.username):
            raise ValueError
        expected.update(alpn=["h2,http/1.1"])
    if q != expected or len(url.query.split("&")) != len(expected) + (
        2 if idx == 0 else 0
    ):
        raise ValueError
    return value + "#" + quote(f"LastVN | 🏳️ RU обход {idx + 1}", safe="")


def fetch(token):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(6)
        sock.connect(SOCK)
        sock.sendall(
            f"GET /sub/{token} HTTP/1.0\r\nHost: lastvn.ru\r\nAccept: text/plain\r\n\r\n".encode()
        )
        with http.client.HTTPResponse(sock) as response:
            response.begin()
            data = response.read(1048577)
            if response.status == 404:
                return None
            if response.status != 200 or len(data) > 1048576:
                raise RuntimeError
            return [
                x for x in data.decode().splitlines() if x and not x.startswith("#")
            ]


def replace(data):
    with tempfile.NamedTemporaryFile(dir=TARGET.parent, delete=False) as out:
        try:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
            os.replace(out.name, TARGET)
        finally:
            Path(out.name).unlink(missing_ok=True)


def rotate(links, tokens):
    old = TARGET.read_bytes()
    prior = old.decode().splitlines()
    if len(prior) != 2 or not tokens:
        raise ValueError
    active = []
    for token in tokens:
        if not re.fullmatch("[0-9a-f]{32}", token):
            raise ValueError
        rows = fetch(token)
        if rows is None:
            continue
        if rows[-2:] != prior:
            raise ValueError
        active.append(token)
    if not active:
        raise ValueError
    if links == prior:
        return len(active)
    backup = (
        Path(tempfile.mkdtemp(dir=BACKUPS, prefix="lastvn-external-")) / TARGET.name
    )
    backup.write_bytes(old)
    print("BACKUP", backup, flush=True)
    try:
        replace(("\n".join(links) + "\n").encode())
        for token in active:
            if fetch(token)[-2:] != links:
                raise RuntimeError
        return len(active)
    except BaseException:
        replace(old)
        print("ROLLBACK_FILE_OK")
        raise


def main():
    os.umask(0o077)
    warnings.simplefilter("error", getpass.GetPassWarning)
    if (
        os.geteuid()
        or not Path("/etc/lastvn-central-de").is_file()
        or TARGET.is_symlink()
        or not TARGET.is_file()
        or TARGET.stat().st_uid
    ):
        raise ValueError
    with open("/run/lock/lastos-admin.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        links = [
            profile(getpass.getpass(prompt), i)
            for i, prompt in enumerate(("VLESS: ", "Trojan: "))
        ]
        tokens = [
            row.split()[1] for row in TOKENS.read_text().splitlines() if row.strip()
        ]
        print("DE_EXTRA_OK", rotate(links, tokens))


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        sys.exit("DE_EXTRA_FAILED " + type(exc).__name__)
