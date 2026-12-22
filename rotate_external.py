"""Manage shared DE subscription entries, without restarting services."""

import fcntl
import getpass
import http.client
import os
from pathlib import Path
import re
import socket
import sys
import tempfile
from urllib.parse import parse_qs, quote, unquote, urlsplit
from ipaddress import IPv4Address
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
    return value + "#" + quote(RU_LABELS[idx], safe="")


EU_NAMES = ("PL обход 1", "NL обход", "PL обход 2")
LEGACY_EU_NAMES = ("Польша обход 1", "Нидерланды обход", "Польша обход 2")
RU_NAMES = ("RU обход 1", "RU обход 2")
EU_FLAGS = ("🇵🇱", "🇳🇱", "🇵🇱")
LABELS = tuple(f"{flag} LastVN | 🏳️ {name}" for flag, name in zip(EU_FLAGS, EU_NAMES))
RU_LABELS = tuple(f"🇷🇺 LastVN | 🏳️ {name}" for name in RU_NAMES)
ALIASES = {}
for flags, names, labels in (
    (EU_FLAGS, EU_NAMES, LABELS),
    (EU_FLAGS, LEGACY_EU_NAMES, LABELS),
    (("🇷🇺", "🇷🇺"), RU_NAMES, RU_LABELS),
):
    for flag, name, label in zip(flags, names, labels):
        for prefix in ("", "🏳️ ", "🏳 ", flag + " "):
            ALIASES[f"LastVN | {prefix}{name}"] = label
        ALIASES[f"{flag} LastVN | 🏳️ {name}"] = label


def with_flags(prior):
    result = []
    for line in prior:
        body, _, fragment = line.partition("#")
        label = ALIASES.get(unquote(fragment))
        if label and body.startswith(("vless://", "trojan://")):
            line = body + "#" + quote(label, safe="")
        result.append(line)
    return result


def europe(raw):
    links = []
    identities = set()
    hosts = set()
    values = raw.strip().replace(r"\://", "://").split()
    if len(values) != 3:
        raise ValueError
    for value, label, port in zip(values, LABELS, (6443, 8443, 8443)):
        body = value.partition("#")[0]
        if not re.fullmatch(r"[!-~]{1,2048}", body):
            raise ValueError
        url = urlsplit(body)
        if (url.scheme != "vless" or url.path or not url.username
                or str(uuid.UUID(url.username)) != url.username
                or not IPv4Address(url.hostname).is_global
                or url.netloc != f"{url.username}@{url.hostname}:{port}"):
            raise ValueError
        query = parse_qs(url.query, strict_parsing=True, keep_blank_values=True)
        if any(len(v) != 1 for v in query.values()):
            raise ValueError
        for key, pattern in (("sni", r"[a-z0-9.-]{1,253}"), ("pbk", r"[a-zA-Z0-9_-]{43}"), ("sid", r"[a-f0-9]{16}")):
            if not re.fullmatch(pattern, query.pop(key, [""])[0]):
                raise ValueError
        expected = dict(flow=["xtls-rprx-vision"], type=["tcp"], security=["reality"], fp=["firefox"])
        if label == LABELS[1]:
            expected["spx"] = ["/"]
        if query != expected:
            raise ValueError
        hosts.add(url.hostname)
        identities.add(url.username)
        links.append(body + "#" + quote(label, safe=""))
    if len(identities) != 1 or len(hosts) != 3:
        raise ValueError
    return links


def merge(prior, links):
    if len(links) == 2:
        if len(prior) < 2:
            raise ValueError
        if len(prior) > 2:
            for i, line in enumerate(prior[:2]):
                if urlsplit(line).hostname != EXPECTED[i][1]:
                    raise ValueError
        return links + prior[2:]
    if len(links) != 3:
        raise ValueError
    keep = []
    for line in prior:
        if ALIASES.get(unquote(line.partition("#")[2])) in LABELS:
            continue
        if any(line.partition("#")[0] == new.partition("#")[0] for new in links):
            continue
        keep.append(line)
    return keep + links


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
    existed = TARGET.exists()
    old = TARGET.read_bytes() if existed else b""
    prior = old.decode().splitlines()
    if links is None:
        if not any(unquote(line.partition("#")[2]) in ALIASES for line in prior):
            raise SystemExit("NO_MATCHING_PROFILES")
        links = with_flags(prior)
    else:
        links = with_flags(merge(prior, links))
    if not tokens:
        raise ValueError
    active = []
    for token in tokens:
        if not re.fullmatch("[0-9a-f]{32}", token):
            raise ValueError
        rows = fetch(token)
        if rows is None:
            continue
        if prior and rows[-len(prior):] != prior:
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
            if fetch(token)[-len(links):] != links:
                raise RuntimeError
        return len(active)
    except BaseException:
        if existed:
            replace(old)
        else:
            TARGET.unlink(missing_ok=True)
        print("ROLLBACK_FILE_OK")
        raise


def main():
    os.umask(0o077)
    warnings.simplefilter("error", getpass.GetPassWarning)
    if (
        os.geteuid()
        or not Path("/etc/lastvn-central-de").is_file()
        or TARGET.is_symlink()
        or (TARGET.exists() and (not TARGET.is_file() or TARGET.stat().st_uid))
    ):
        raise ValueError
    with open("/run/lock/lastos-admin.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if sys.argv[1:] == ["--eu"]:
            links = europe(getpass.getpass("PL1 NL PL2 (hidden): "))
        elif sys.argv[1:] == ["--flags"]:
            links = None
        elif not sys.argv[1:]:
            links = [profile(getpass.getpass(prompt), i)
                     for i, prompt in enumerate(("VLESS: ", "Trojan: "))]
        else:
            raise ValueError
        tokens = [
            row.split()[1] for row in TOKENS.read_text().splitlines() if row.strip()
        ]
        print("DE_EXTRA_OK", rotate(links, tokens))


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        sys.exit("DE_EXTRA_FAILED " + type(exc).__name__)
