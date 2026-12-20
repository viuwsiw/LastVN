#!/usr/bin/env python3
"""LastVN HTTPS subscription endpoint and account card."""

import base64
import binascii
from contextlib import closing
from copy import deepcopy
import fcntl
import grp
import getpass
import http.client
from html import escape
from http.server import BaseHTTPRequestHandler
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
import secrets
import socketserver
import sqlite3
import subprocess
import sys
import tempfile
import time
from urllib.parse import parse_qs, quote, unquote, urlencode, urlsplit

try:
    from lastvn_aeza_split import split_profile
except ModuleNotFoundError as error:
    if error.name != "lastvn_aeza_split":
        raise
    split_profile = None

CENTRAL_DE = Path("/etc/lastvn-central-de").is_file()
FLAG = "🇩🇪" if CENTRAL_DE else "🇳🇱"
NAME = "LastVN: Германия 🇩🇪" if CENTRAL_DE else "LastVN: первый, нидерландский 🇳🇱"
SPLIT_LABEL = "LastVN | 🇷🇺 → 🇳🇱 XHTTP Split"
DE_ONLY = CENTRAL_DE and Path("/etc/lastvn-de-splits").is_file()
EXTERNAL = Path("/etc/lastvn-de-external.txt")
EXTERNAL_LABELS = ("🇷🇺 LastVN | 🏳️ RU обход 1", "🇷🇺 LastVN | 🏳️ RU обход 2")
DE_DIRECT = ("92.243.74.67", 443)
NL_ENTRY = ("213.108.21.54", 443)
DE_ENTRY = ("92.243.74.67", 19445)
RU_ENTRY = ("193.233.250.22", 19444)
TOKENS = Path("/usr/local/etc/xray/lastvn.tokens")
PROFILES = Path("/var/www/lastvn/sub")
POLICY = Path("/etc/lastos-limits.json")
LIVE = Path("/etc/lastos-limits-live")
USAGE = Path("/var/lib/lastos-limits/usage.db")
TRANSPORTS = Path("/etc/lastos-transports.json")
RU_RELAY = Path("/etc/lastvn-aeza-relay")
XRAY_CONFIG = Path("/usr/local/etc/xray/config.json")
XRAY = "/usr/local/bin/xray"
XRAY_DROPIN = Path("/etc/systemd/system/xray.service.d/99-lastvn-transports.conf")
CERT_HOOK = Path("/etc/letsencrypt/renewal-hooks/deploy/lastvn-transports")
CERT_DIR = Path("/etc/lastvn-transports")
CERT_GROUP = "lastvn-certs"
PROFILE = Path("/etc/lastvn-ws/profile.tsv")
NGINX = Path("/etc/nginx/conf.d/lastvn-ws.conf")
UNIT = Path("/etc/systemd/system/lastvn-subscription.service")
SOCKET = Path("/run/lastvn-subscription/http.sock")
ROUTE = re.compile(r"/sub/([a-f0-9]{32})(-split)?")
GIB = 1024**3
TRANSPORT_TAGS = ("lastvn-tcp", "lastvn-tls-ws", "lastvn-tls-grpc", "lastvn-hysteria")
WS_LOCAL, GRPC_LOCAL = 16201, 16202

STYLE = """
:root{color-scheme:dark;--bg:#0c1010;--panel:#151b1a;--ink:#f0f7f4;--muted:#a4b5ad;--accent:#adf4ce;--line:#2c3933}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;padding:clamp(26px,7vw,100px) 24px;background:radial-gradient(ellipse at top right,#1a352b,transparent 48%),var(--bg);color:var(--ink);font:16px/1.5 Inter,system-ui,sans-serif}
main{max-width:760px;margin:auto}
header{display:flex;flex-direction:column;gap:12px;margin-bottom:36px}
.brand{font-weight:800;letter-spacing:-.05em;color:var(--accent)}
h1{font-size:clamp(32px,6vw,57px);letter-spacing:-.052em;line-height:1.05;margin:0;max-width:700px}
.account{color:var(--muted);margin:4px 0 0}
.account strong{color:var(--ink);overflow-wrap:anywhere}
.card{border:1px solid var(--line);background:linear-gradient(140deg,#1c2923,var(--panel) 55%);border-radius:24px;padding:clamp(21px,5vw,38px)}
.usage{font-size:clamp(34px,7vw,64px);font-variant-numeric:tabular-nums;font-weight:750;line-height:1.12;letter-spacing:-.05em;margin:5px 0 15px}
h2{margin:0;color:var(--muted);font-size:14px;font-weight:600;letter-spacing:.02em}
progress{width:100%;height:10px;border:0;border-radius:8px;display:block;margin-bottom:14px;appearance:none;overflow:hidden;background:#2c3933}
progress::-webkit-progress-bar{background:#2c3933}progress::-webkit-progress-value{background:var(--accent)}progress::-moz-progress-bar{background:var(--accent)}
.small{color:var(--muted);margin:0;font-size:14px}
.metrics{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin:12px 0 23px}
.metric{background:var(--panel);border:1px solid var(--line);border-radius:17px;padding:17px 21px}
.metric p{font-size:clamp(18px,3vw,25px);font-weight:700;margin:5px 0 0;letter-spacing:-.025em}
.actions{display:flex;gap:14px;flex-wrap:wrap;align-items:center}
.profiles{margin-top:26px}.profiles ul{display:flex;flex-wrap:wrap;gap:8px;padding:0;list-style:none;color:var(--muted)}
.profiles li{border:1px solid var(--line);border-radius:12px;padding:6px 10px;font-size:14px}
button,a{display:inline-block;border-radius:12px;padding:10px 16px;font:inherit;font-weight:650;text-decoration:none}
button{appearance:none;border:0;background:var(--accent);color:#101c16;cursor:pointer}
a{color:var(--ink);border:1px solid var(--line)}
button:focus-visible,a:focus-visible{outline:3px solid #e3fff0;outline-offset:3px}
#notice{min-height:21px;margin-top:10px;overflow-wrap:anywhere}
@media(max-width:430px){body{padding:26px 16px}.metrics{grid-template-columns:1fr}header{margin-bottom:24px}}
"""
SCRIPT = """
const notice = document.querySelector('#notice');
for (const button of document.querySelectorAll('button[data-format]')) {
  button.addEventListener('click', async () => {
    const url = new URL(location.href);
    url.search = '';
    url.hash = '';
    if (button.dataset.format) url.searchParams.set('format', button.dataset.format);
    try {
      await navigator.clipboard.writeText(url.href);
      notice.textContent = 'Ссылка скопирована';
    } catch (_) {
      notice.textContent = url.href;
    }
  });
}
"""


def number(value):
    return f"{value:,.2f}".replace(",", " ").replace(".", ",")


def card(nick, used, quota, rate, route, has_transports=False, *, uploaded=None, has_ru_split=False):
    traffic = f"{number(used / GIB)} ГиБ" if used is not None else "Нет данных"
    quota_label = f"{number(quota / GIB)} ГиБ" if quota else "Безлимит"
    speed_label = f"{rate} Мбит/с" if rate else "Без ограничения"
    upload_line = f'<p class="small">Отправлено {number(uploaded / GIB)} ГиБ</p>' if uploaded is not None else ""
    split_button = (f'<button type="button" data-format="ru-nl">Скопировать {SPLIT_LABEL}</button>'
                    if has_ru_split else "")
    if quota and used is not None:
        proportion = max(0, min(100, int(used * 100 / quota)))
        usage_detail = ("Квота исчерпана" if used >= quota
                        else f"Осталось {number((quota - used) / GIB)} ГиБ")
        usage_bar = f'<progress value="{proportion}" max="100" aria-label="Использовано квоты"></progress>'
    else:
        usage_detail = "Лимит объёма не задан" if not quota else "Данные счётчика пока недоступны"
        usage_bar = ""
    transports = ""
    if DE_ONLY:
        transports = """<section class="profiles"><h2>Профили VLESS</h2>
<ul><li>WebSocket ⚡</li><li>TCP + REALITY</li><li>gRPC</li></ul>
<h2>Split · Download | Upload</h2><ul><li>🇷🇺 RU | 🇩🇪 DE</li><li>🇩🇪 DE | 🇷🇺 RU</li></ul></section>"""
    elif has_transports:
        transports = f"""<section class="profiles"><h2>Профили VLESS</h2>
<ul><li>XHTTP + REALITY</li><li>TCP + REALITY</li><li>WebSocket + TLS</li>
<li>gRPC + TLS</li><li>Hysteria + TLS</li></ul>
<a href="{escape(route, quote=True)}?format=hysteria">Скачать Hysteria для Xray</a></section>"""
    if CENTRAL_DE and EXTERNAL.is_file():
        transports += '<section class="profiles"><h2>Дополнительные профили</h2><ul>' + "".join(
            f"<li>{escape(unquote(line.partition('#')[2]))}</li>" for line in EXTERNAL.read_text().splitlines() if "#" in line) + "</ul></section>"
    content = f"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>{escape(NAME)}</title><style>{STYLE}</style></head>
<body><main>
<header><h1><span class="brand">LastVN</span>: {escape(NAME.partition(': ')[2])}</h1>
<p class="account">Пользователь <strong>{escape(nick)}</strong></p></header>
<section class="card" aria-labelledby="download"><h2 id="download">Скачано</h2><p class="usage">{traffic}</p>
{usage_bar}<p class="small">{usage_detail}</p>{upload_line}</section>
<div class="metrics"><section class="metric"><h2>Квота скачивания</h2><p>{quota_label}</p></section>
<section class="metric"><h2>Скорость скачивания</h2><p>{speed_label}</p></section></div>
<div class="actions"><button type="button" data-format="">Скопировать подписку</button>
{split_button}
<a href="{escape(route, quote=True)}?format=profile">Открыть профиль</a></div>
<p id="notice" class="small" role="status"></p>
{transports}
</main><script>{SCRIPT}</script></body></html>"""
    return content.encode()


def account_for(token):
    import hashlib
    import time
    expiry = Path("/etc/lastvn-expiry.json")
    try:
        deadlines = json.loads(expiry.read_text())
    except FileNotFoundError:
        deadlines = {}
    except ValueError:
        return None
    if not isinstance(deadlines,dict):
        return None
    key = hashlib.sha256(token.encode()).hexdigest()
    if key in deadlines and (type(deadlines[key]) is not int or time.time() >= deadlines[key]):
        return None
    with TOKENS.open(encoding="utf-8") as source:
        for line in source:
            parts = line.split()
            if len(parts) == 2 and secrets.compare_digest(parts[1].encode(), token.encode()):
                return parts[0]
    return None


def counters(nick):
    item = {}
    try:
        item = json.loads(POLICY.read_text()).get(nick, {})
    except (OSError, ValueError):
        pass
    tracked = LIVE.exists() and bool(item) and not item.get("blocked")
    used = 0 if tracked else None
    uploaded = None
    if USAGE.is_file():
        try:
            with closing(sqlite3.connect(f"file:{USAGE}?mode=ro", uri=True, timeout=0.4)) as db:
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("BEGIN")
                row = db.execute("SELECT bytes FROM usage WHERE nick = ?", (nick,)).fetchone()
                if row:
                    used = row[0]
                if db.execute("SELECT 1 FROM sqlite_schema WHERE name = 'usage_upload' AND type = 'table'").fetchone():
                    upload = db.execute("SELECT bytes FROM usage_upload WHERE nick = ?", (nick,)).fetchone()
                    uploaded = upload[0] if upload else (0 if tracked else None)
        except sqlite3.Error:
            used = None
            uploaded = None
    return used, uploaded, item.get("quota", 0), item.get("mbps", 0)


def portal_links(notice):
    links = ()
    if CENTRAL_DE:
        site = 'https://lastvn.ru/'
        values = dict(row.split(' · ',1) for row in notice.splitlines() if ' · ' in row)
        def compact(value):
            if len(value) <= 17:
                return value
            return value[:13] + '...'
        nick = compact(values.get('Ник','—'))
        rows = ['+--- LastVN / DE ---+', '| USER  '+nick]
        for field,label in [('Скачано','DOWN'),('Отправлено','UP'),('Квота скачивания','QUOTA'),('Скорость','SPEED')]:
            if field in values:
                rows.append('| '+label.ljust(6)+compact(values[field].replace('без ограничения','без лимита')))
        rows.extend(['+-------------------+',site])
        notice = '\n'.join(rows)
        if len(notice)>200:
            rows[0]='+ LastVN +'
            rows[-2]='+--------+'
            notice = '\n'.join(rows)
        if len(notice)>200:
            notice = notice.replace('| ','|').replace('  ',' ')
        links = (('profile-web-page-url', site), ('support-url', site))
    return (("announce", "base64:" + base64.b64encode(notice[:200].encode()).decode("ascii")), *links)


def app_metadata(nick, used, quota, rate, *, uploaded=None, ru_split=False):
    short_nick = nick if len(nick) <= 10 else nick[:9] + "…"
    title = ru_split if ru_split else f"LastVN · {short_nick}"
    traffic = f"{number(used / GIB)} ГиБ" if used is not None else "нет данных"
    quota_label = f"{number(quota / GIB)} ГиБ" if quota else "безлимит"
    speed_label = f"{rate} Мбит/с" if rate else "без ограничения"
    lines = [f"Ник · {nick}", f"Скачано · {traffic}"]
    if uploaded is not None:
        lines.append(f"Отправлено · {number(uploaded / GIB)} ГиБ")
    lines.extend((f"Квота скачивания · {quota_label}", f"Скорость · {speed_label}"))
    notice = "\n".join(lines)
    if uploaded is None:
        userinfo = "0" if used is None else f"upload=0; download={used}; total={quota}; expire=0"
    else:
        # Clients add both directions. The download-only quota is in the announcement.
        userinfo = f"upload={uploaded}; download={used or 0}; total=0; expire=0"
    return (
        ("profile-title", "base64:" + base64.b64encode(title.encode()).decode("ascii")),
        *portal_links(notice),
        ("subscription-userinfo", userinfo),
        ("profile-update-interval", "1"),
    )


def decoded_profiles(data):
    return base64.b64decode(data, validate=True).decode().splitlines()


def direct_profile(data):
    return urlsplit(next(line for line in decoded_profiles(data) if line.startswith("vless://")))


def relay_address():
    if CENTRAL_DE:
        return None
    try:
        return IPv4Address(RU_RELAY.read_text().strip())
    except (OSError, ValueError):
        return None


def ru_split_document(profile, relay):
    if split_profile is None or relay is None:
        raise ValueError("Сплит RU → NL выключен")
    for link in decoded_profiles(profile.strip()):
        url = urlsplit(link)
        if url.scheme != "vless" or (url.port or 443) != 443:
            continue
        params = parse_qs(url.query)
        if params.get("type") in (["xhttp"], ["splithttp"]) and params.get("security") == ["reality"]:
            document = split_profile(link, relay, 443)
            document["remarks"] = SPLIT_LABEL
            return document
    raise ValueError("Нужен прямой профиль XHTTP + REALITY на порту 443")


def transport_links(user, settings):
    direct = parse_qs(user.query)
    reality = {name: direct[name][0] for name in ("sni", "fp", "pbk", "sid")}
    tls = {"security": "tls", "sni": settings["hostname"]}
    for address, port, parameters, label in (
        (user.hostname, settings["raw_port"], {"security": "reality", "type": "tcp", **reality}, "TCP + Reality"),
        (settings["hostname"], settings["tls_port"], {**tls, "type": "ws",
             "host": settings["hostname"], "path": settings["path"]}, "WebSocket ⚡"),
        (settings["hostname"], settings["tls_port"], {**tls, "type": "grpc",
             "alpn": "h2", "serviceName": settings["grpc"]}, "gRPC"),
    ):
        query = urlencode({"encryption": "none", **parameters}, quote_via=quote)
        yield f"vless://{user.username}@{address}:{port}?{query}#{quote('LastVN | ' + FLAG + ' ' + label, safe='')}"


def hysteria_profile(user, settings):
    return json.dumps({
        "remarks": f"LastVN | {FLAG} Hysteria",
        "inbounds": [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks",
                      "settings": {"udp": True}}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {
                "address": settings["hostname"], "port": settings["hysteria_port"],
                "id": user.username, "encryption": "none",
            },
            "streamSettings": {
                "network": "hysteria", "security": "tls",
                "tlsSettings": {"serverName": settings["hostname"], "alpn": ["h3"]},
                "hysteriaSettings": {"version": 2, "auth": settings["hysteria_auth"]},
            },
        }],
    }, ensure_ascii=False, indent=2).encode()


def label_direct(line):
    if not line.startswith("vless://"):
        return line
    url = urlsplit(line)
    params = parse_qs(url.query)
    network = params.get("type", ["tcp"])[0]
    transport = {"xhttp": "XHTTP", "splithttp": "XHTTP", "grpc": "gRPC", "ws": "WebSocket ⚡"}.get(network, network.upper())
    if params.get("security") == ["reality"]:
        transport += " + REALITY"
    return url._replace(fragment=quote("LastVN | " + FLAG + " " + transport, safe="")).geturl()


def subscription_variant(lines, entry, download, label, source=NL_ENTRY):
    for line in lines:
        url = urlsplit(line)
        if url.scheme != "vless" or (url.hostname, url.port or 443) != source:
            continue
        params = dict(parse_qs(url.query, keep_blank_values=True))
        if (params.get("type") not in (["xhttp"], ["splithttp"]) or params.get("security") != ["reality"]
                or not all(params.get(k, [""])[0] for k in ("path", "pbk", "sni")) or not url.username):
            continue
        extra = json.loads(params.get("extra", ["{}"])[0])
        if not isinstance(extra, dict) or "downloadSettings" in extra:
            continue
        url = url._replace(netloc=f"{url.username}@{entry[0]}:{entry[1]}", fragment=quote(label, safe=""))
        if download is None:
            return url.geturl()
        reality = {dst: params[src][0] for src, dst in (("sni", "serverName"), ("pbk", "publicKey"),
                    ("sid", "shortId"), ("fp", "fingerprint"), ("spx", "spiderX")) if src in params}
        down = {k: params[k][0] for k in ("host", "path") if k in params}
        extra["downloadSettings"] = dict(address=download[0], port=download[1], network="xhttp", security="reality",
                                         realitySettings=reality, xhttpSettings=down)
        params.update(mode=["packet-up"], extra=[json.dumps(extra, separators=(",", ":"))])
        return url._replace(query=urlencode(params, doseq=True)).geturl()


def branded_profile(data, split, settings, token=None):
    if split:
        document = json.loads(data)
        document["remarks"] = "LastVN | 🇳🇱 XHTTP Split"
        return json.dumps(document, ensure_ascii=False).encode()
    original = decoded_profiles(data)
    extras = EXTERNAL.read_text().splitlines() if CENTRAL_DE and EXTERNAL.is_file() else []
    if DE_ONLY:
        tcp, ws, grpc = transport_links(direct_profile(data), settings)
        links = [ws, tcp, grpc]
        for down, up, countries in ((RU_ENTRY, DE_DIRECT, "🇷🇺 RU | 🇩🇪 DE"),
                                    (DE_DIRECT, RU_ENTRY, "🇩🇪 DE | 🇷🇺 RU")):
            label = f"LastVN | {countries} Split (Download | Upload)"
            link = subscription_variant(original, up, down, label, source=DE_DIRECT)
            if not link:
                raise ValueError("Missing DE XHTTP source")
            links.append(link)
        return base64.b64encode("\n".join(links + extras).encode())
    links = [label_direct(line) for line in original]
    if settings:
        links.extend(transport_links(direct_profile(data), settings))
    variants = []
    if not CENTRAL_DE and Path("/etc/lastvn-sub-de.enabled").is_file():
        variants.extend([
            (DE_ENTRY, None, "LastVN | 🇩🇪 XHTTP + REALITY"),
            (NL_ENTRY, DE_ENTRY, "LastVN | 🇳🇱 → 🇩🇪 XHTTP Split"),
            (DE_ENTRY, NL_ENTRY, "LastVN | 🇩🇪 → 🇳🇱 XHTTP Split"),
        ])
    if not CENTRAL_DE and Path("/etc/lastvn-sub-upload.enabled").is_file():
        variants.append((RU_ENTRY, NL_ENTRY, SPLIT_LABEL))
    for entry, download, label in variants:
        try:
            link = subscription_variant(original, entry, download, label)
        except (TypeError, ValueError):
            continue
        if link:
            links.append(link)
    if token:
        for role in ("de", "ru"):
            try:
                registry = Path("/var/lib/lastvn-central-ws") / (role + ".json")
                link = json.loads(registry.read_text()).get(token)
                if link and urlsplit(link).username == direct_profile(data).username:
                    links.append(link)
            except (OSError, ValueError, StopIteration):
                continue
    return base64.b64encode("\n".join(links + extras).encode())


def _lastvn_names(generate):
    import base64
    import binascii
    from functools import wraps
    from urllib.parse import parse_qs, quote, unquote, urlsplit

    @wraps(generate)
    def named(*args, **kwargs):
        data = generate(*args, **kwargs)
        if not isinstance(data, bytes):
            return data
        try:
            lines = base64.b64decode(data, validate=True).decode().splitlines(keepends=True)
        except (binascii.Error, ValueError):
            return data
        changed = False
        for i, line in enumerate(lines):
            if not line.startswith('vless://'):
                continue
            body, _, fragment = line.partition('#')
            name = unquote(fragment.rstrip('\r\n'))
            prefix = 'LastVN | 🇩🇪 '
            if not name.startswith(prefix):
                continue
            try:
                url = urlsplit(body)
                params = parse_qs(url.query)
                port = url.port
            except ValueError:
                continue
            label = name[len(prefix):]
            if (label in ('WebSocket', 'WebSocket ⚡') and params.get('type') == ['ws']
                    and params.get('security') == ['tls']):
                label = 'WebSocket 1 ⚡⚡' if port == 19450 else 'WebSocket 2 ⚡⚡'
            elif (label in ('TCP + Reality', 'TCP + REALITY') and params.get('type',['tcp']) in (['tcp'],['raw'])
                  and params.get('security') == ['reality']):
                label = 'TCP + Reality ⚡'
            else:
                continue
            lines[i] = body + '#' + quote(prefix + label, safe='') + fragment[len(fragment.rstrip('\r\n')):]
            changed = True
        return base64.b64encode(''.join(lines).encode()) if changed else data
    return named


branded_profile = _lastvn_names(branded_profile)


class Handler(BaseHTTPRequestHandler):
    timeout = 3

    def log_message(self, *args):
        # The URL contains the subscription's bearer secret.
        return

    def answer(self, status, body, content_type, headers=()):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "private, no-store")
        self.send_header("Vary", "Accept, Sec-Fetch-Mode")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'")
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        location = urlsplit(self.path)
        match = ROUTE.fullmatch(location.path)
        if match is None or (CENTRAL_DE and match.group(2)):
            self.answer(404, b"Not found", "text/plain")
            return
        token, split = match.groups()
        try:
            profile = (PROFILES / (token + (split or ""))).read_bytes()
            nick = account_for(token)
            if not nick:
                raise FileNotFoundError
        except OSError:
            self.answer(404, b"Not found", "text/plain")
            return
        used, uploaded, quota, rate = counters(nick)
        formats = parse_qs(location.query, keep_blank_values=True).get("format", [])
        if "ru-nl" in formats:
            if split or formats != ["ru-nl"]:
                self.answer(404, b"Not found", "text/plain")
                return
            try:
                document = ru_split_document(profile, relay_address())
            except (ValueError, TypeError):
                self.answer(404, b"Profile not found", "text/plain")
                return
            self.answer(200, json.dumps(document, ensure_ascii=False).encode(), "application/json",
                        app_metadata(nick, used, quota, rate, uploaded=uploaded, ru_split=SPLIT_LABEL))
            return
        settings = json.loads(TRANSPORTS.read_text()) if TRANSPORTS.is_file() and not split else {}
        if location.query == "format=hysteria":
            if DE_ONLY or not settings:
                self.answer(404, b"Not found", "text/plain")
                return
            try:
                config = hysteria_profile(direct_profile(profile), settings)
            except (ValueError, StopIteration):
                self.answer(404, b"Profile not found", "text/plain")
                return
            self.answer(200, config, "application/json",
                        (("Content-Disposition", 'attachment; filename="LastVN-Hysteria.json"'),))
            return
        manually = location.query == "format=profile"
        accept_html = "text/html" in self.headers.get("Accept", "")
        navigation = self.headers.get("Sec-Fetch-Mode", "") in ("", "navigate")
        if not manually and accept_html and navigation:
            has_ru_split = False
            if not split and (relay := relay_address()) is not None:
                try:
                    ru_split_document(profile, relay)
                    has_ru_split = True
                except (ValueError, TypeError):
                    pass
            self.answer(200, card(nick, used, quota, rate, location.path, bool(settings),
                                  uploaded=uploaded, has_ru_split=has_ru_split), "text/html; charset=utf-8")
            return
        try:
            profile = branded_profile(profile, split, settings, token)
        except (ValueError, TypeError, KeyError, StopIteration, UnicodeError, binascii.Error):
            if DE_ONLY:
                self.answer(503, b"Profile unavailable", "text/plain")
                return
            # Keep nonstandard legacy profiles importable.
            pass
        # LastVN gaming v1
        if CENTRAL_DE and not split:
            try:
                import hashlib as gaming_hash
                import time as gaming_clock
                gaming_path = Path('/run/lastvn-gaming/links.json')
                if 0 <= gaming_clock.time()-gaming_path.stat().st_mtime < 30:
                    gaming_key = gaming_hash.sha256((nick+'\0'+token).encode()).hexdigest()
                    gaming_link = json.loads(gaming_path.read_bytes()).get(gaming_key)
                    if gaming_link and gaming_link.startswith('hysteria2://'):
                        gaming_lines = decoded_profiles(profile.strip())
                        if gaming_lines and gaming_link not in gaming_lines:
                            gaming_lines.insert(1, gaming_link)
                            profile = base64.b64encode('\n'.join(gaming_lines).encode())
            except (OSError, ValueError, TypeError, AttributeError):
                pass
        # LastVN gaming443 v1
        if CENTRAL_DE and not split:
            try:
                import hashlib as gaming_hash
                import time as gaming_clock
                gaming_path = Path('/run/lastvn-gaming443/links.json')
                if 0 <= gaming_clock.time()-gaming_path.stat().st_mtime < 30:
                    gaming_key = gaming_hash.sha256((nick+'\0'+token).encode()).hexdigest()
                    gaming_link = json.loads(gaming_path.read_bytes()).get(gaming_key)
                    if gaming_link and gaming_link.startswith('hysteria2://'):
                        gaming_lines = decoded_profiles(profile.strip())
                        if gaming_lines and gaming_link not in gaming_lines:
                            gaming_lines.insert(2, gaming_link)
                            profile = base64.b64encode('\n'.join(gaming_lines).encode())
            except (OSError, ValueError, TypeError, AttributeError):
                pass
        # LastVN Gaming extra v1
        if CENTRAL_DE and not split:
            try:
                import hashlib as extra_hash
                import time as extra_time
                extra_path = Path('/run/lastvn-gaming-extra/links.json')
                if 0 <= extra_time.time() - extra_path.stat().st_mtime < 30:
                    extra_key = extra_hash.sha256((nick+'\0'+token).encode()).hexdigest()
                    pair = json.loads(extra_path.read_bytes()).get(extra_key)
                    if (isinstance(pair, list) and len(pair) == 2 and
                            pair[0].startswith('hysteria2://') and pair[1].startswith('tuic://')):
                        lines_extra = decoded_profiles(profile.strip())
                        if lines_extra:
                            pos = 1
                            while pos < len(lines_extra) and lines_extra[pos].startswith('hysteria2://'):
                                pos += 1
                            lines_extra[pos:pos] = [x for x in pair if x not in lines_extra]
                            profile = base64.b64encode('\n'.join(lines_extra).encode())
            except (OSError, ValueError, TypeError, AttributeError):
                pass
        metadata = app_metadata(nick, used, quota, rate, uploaded=uploaded, ru_split="LastVN | 🇳🇱 XHTTP Split" if split else None)
        if not manually and not split:
            try:
                links = decoded_profiles(profile.strip())
            except (ValueError, UnicodeError):
                # Some older profiles cannot be safely decoded. Serve them as stored.
                pass
            else:
                settings_lines = [f"#{name}: {value}" for name, value in metadata]
                profile = ("\n".join(settings_lines + links) + "\n").encode()
        headers = metadata + (
            ("x-lastvn-user", quote(nick, safe="")),
            ("x-lastvn-download-limit-mbps", str(rate)),
        )
        self.answer(200, profile, "application/json" if split else "text/plain; charset=utf-8", headers)

        if CENTRAL_DE and self.command == "GET":
            # Never wait for the optional local observer or send the bearer token.
            try:
                import hashlib, socket
                hwid = (self.headers.get("X-LastVN-Hwid") or self.headers.get("X-LastVN-ID", ""))[:256]
                device_key = hashlib.sha256((token + ":" + hwid).encode()).hexdigest() if hwid else ""
                event = [hashlib.sha256(token.encode()).hexdigest(), int(time.time()),
                         self.headers.get("X-LastVN-Address", "")[:64],
                         self.headers.get("X-LastVN-Model", "")[:100],
                         self.headers.get("User-Agent", "")[:512], device_key,
                         self.headers.get("X-LastVN-OS", "")[:48],
                         self.headers.get("X-LastVN-Version", "")[:48]]
                with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
                    sock.setblocking(False)
                    sock.sendto(json.dumps(event).encode(), "/run/lastvn-data/profile-event.sock")
            except OSError:
                pass

    do_HEAD = do_GET


def write(path, content, mode=0o644):
    fd, temporary = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            os.fchmod(stream.fileno(), mode)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def run(*args):
    subprocess.run(args, check=True)


def checked_config(config):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".json") as draft:
        json.dump(config, draft)
        draft.flush()
        run(XRAY, "run", "-test", "-c", draft.name)


def tls_files(nginx):
    cert = re.search(r"(?m)^\s*ssl_certificate\s+(/[^;\s]+);$", nginx)
    key = re.search(r"(?m)^\s*ssl_certificate_key\s+(/[^;\s]+);$", nginx)
    if not cert or not key:
        raise ValueError("В существующем TLS-входе не найдена пара сертификат/ключ")
    return Path(cert[1]), Path(key[1])


def sync_certificate():
    certificate, private_key = tls_files(NGINX.read_text())
    try:
        group = grp.getgrnam(CERT_GROUP)
    except KeyError:
        run("groupadd", "--system", CERT_GROUP)
        group = grp.getgrnam(CERT_GROUP)
    CERT_DIR.mkdir(mode=0o750, exist_ok=True)
    os.chown(CERT_DIR, 0, group.gr_gid)
    CERT_DIR.chmod(0o750)
    for target, source in ((CERT_DIR / "tls.crt", certificate), (CERT_DIR / "tls.key", private_key)):
        write(target, source.read_text(), 0o640)
        os.chown(target, 0, group.gr_gid)


def transport_config(config, settings, certificate, private_key):
    main = config["inbounds"][0]
    if main.get("protocol") != "vless":
        raise ValueError("Основной вход Xray должен быть VLESS")
    reality = deepcopy(main["streamSettings"]["realitySettings"])
    common = {"protocol": "vless", "settings": deepcopy(main["settings"])}
    if "sniffing" in main:
        common["sniffing"] = deepcopy(main["sniffing"])
    base = [
        (TRANSPORT_TAGS[0], "::", settings["raw_port"],
         {"network": "raw", "security": "reality", "realitySettings": reality}),
        (TRANSPORT_TAGS[1], "127.0.0.1", WS_LOCAL,
         {"network": "ws", "wsSettings": {"path": settings["path"]}}),
        (TRANSPORT_TAGS[2], "127.0.0.1", GRPC_LOCAL,
         {"network": "grpc", "grpcSettings": {"serviceName": settings["grpc"]}}),
        (TRANSPORT_TAGS[3], "::", settings["hysteria_port"],
         {"network": "hysteria", "security": "tls",
          "hysteriaSettings": {"version": 2, "auth": settings["hysteria_auth"]},
          "tlsSettings": {"alpn": ["h3"], "certificates": [
              {"certificateFile": certificate, "keyFile": private_key},
          ]}}),
    ]
    config["inbounds"] = [item for item in config["inbounds"] if item.get("tag") not in TRANSPORT_TAGS]
    for tag, listen, port, stream in base:
        config["inbounds"].append({**deepcopy(common), "tag": tag, "listen": listen, "port": port,
                                   "streamSettings": stream})
    for rule in config.get("routing", {}).get("rules", []):
        if rule.get("outboundTag", "").startswith("lastos-limit-"):
            rule["inboundTag"] = list(dict.fromkeys([main["tag"], *TRANSPORT_TAGS]))


def nginx_transports(config, settings):
    start, end = "    # BEGIN LASTVN TRANSPORTS", "    # END LASTVN TRANSPORTS"
    config = re.sub(rf"(?ms)^{start}\n.*?^{end}\n", "", config)
    marker = "    location / {"
    if config.count(marker) != 1:
        raise ValueError("Не найдена точка вставки TLS-транспортов nginx")
    options = "" if re.search(r"(?m)^\s*http2 on;\s*$", config) else "    http2 on;\n"
    return config.replace(marker, f"""{start}
{options}    location = {settings['path']} {{
        proxy_pass http://127.0.0.1:{WS_LOCAL};
        proxy_buffer_size 16k;
        proxy_buffers 4 16k;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }}
    location ^~ /{settings['grpc']}/ {{
        grpc_pass grpc://127.0.0.1:{GRPC_LOCAL};
        client_max_body_size 0;
        grpc_read_timeout 300s;
        grpc_send_timeout 300s;
    }}
{end}
{marker}""", 1)


def check_port(port, network):
    args = "-Hlnu" if network == "udp" else "-Hlnt"
    result = subprocess.run(("ss", args, f"sport = :{port}"), check=True, capture_output=True, text=True)
    if result.stdout.strip():
        raise ValueError(f"Порт {port}/{network} занят")


def install_transports():
    nginx = NGINX.read_text()
    host, tls_port, *_ = PROFILE.read_text().strip().split("\t")
    config = json.loads(XRAY_CONFIG.read_text())
    previous = json.loads(TRANSPORTS.read_text()) if TRANSPORTS.exists() else {}
    settings = previous or {
        "hostname": host, "tls_port": int(tls_port), "raw_port": 2443,
        "hysteria_port": int(tls_port), "path": "/ws-" + secrets.token_hex(10),
        "grpc": "grpc-" + secrets.token_hex(10), "hysteria_auth": secrets.token_hex(24),
    }
    if [settings["hostname"], settings["tls_port"]] != [host, int(tls_port)]:
        raise ValueError("Изменился адрес или порт существующего TLS-входа")
    if not all(tag in {item.get("tag") for item in config["inbounds"]} for tag in TRANSPORT_TAGS):
        for port, network in ((settings["raw_port"], "tcp"), (WS_LOCAL, "tcp"),
                              (GRPC_LOCAL, "tcp"), (settings["hysteria_port"], "udp")):
            check_port(port, network)
    certificate, private_key = tls_files(nginx)
    checked = deepcopy(config)
    transport_config(checked, settings, str(certificate), str(private_key))
    checked_config(checked)
    sync_certificate()
    transport_config(config, settings, str(CERT_DIR / "tls.crt"), str(CERT_DIR / "tls.key"))
    rewritten = nginx_transports(nginx, settings)
    changes = {
        NGINX: rewritten,
        XRAY_CONFIG: json.dumps(config, ensure_ascii=False, indent=2) + "\n",
        XRAY_DROPIN: f"[Service]\nSupplementaryGroups={CERT_GROUP}\n",
    }
    if Path(certificate).is_relative_to("/etc/letsencrypt/live"):
        lineage = certificate.parent
        changes[CERT_HOOK] = f'''#!/bin/sh
if [ "${{RENEWED_LINEAGE:-}}" = "{lineage}" ]; then
    /usr/local/sbin/lastos-subscriptions refresh-cert && systemctl try-restart xray
fi
'''
    XRAY_DROPIN.parent.mkdir(parents=True, exist_ok=True)
    if CERT_HOOK in changes:
        CERT_HOOK.parent.mkdir(parents=True, exist_ok=True)
    before = {path: (path.read_text(), path.stat().st_mode & 0o777) if path.exists() else None
              for path in changes}
    restarted = False
    try:
        for path, content in changes.items():
            mode = 0o755 if path == CERT_HOOK else 0o644
            if path == XRAY_CONFIG:
                mode = before[path][1]
            write(path, content, mode)
        run("nginx", "-t")
        run("systemctl", "daemon-reload")
        restarted = True
        run("systemctl", "restart", "xray")
        run("systemctl", "is-active", "--quiet", "xray")
        run("systemctl", "reload", "nginx")
        write(TRANSPORTS, json.dumps(settings, indent=2) + "\n", 0o600)
    except BaseException:
        for path, previous_contents in before.items():
            if previous_contents is None:
                path.unlink(missing_ok=True)
            else:
                write(path, *previous_contents)
        subprocess.run(("systemctl", "daemon-reload"), check=False)
        if restarted:
            subprocess.run(("systemctl", "restart", "xray"), check=False)
        subprocess.run(("systemctl", "reload", "nginx"), check=False)
        raise
    try:
        status = subprocess.run(("ufw", "status"), capture_output=True, text=True,
                                env={**os.environ, "LC_ALL": "C"}, check=False)
    except FileNotFoundError:
        pass
    else:
        if status.stdout.splitlines()[:1] == ["Status: active"]:
            run("ufw", "allow", f"{settings['raw_port']}/tcp")
            run("ufw", "allow", f"{settings['hysteria_port']}/udp")
    print("Подписки действующих и новых пользователей дополнены транспортами VLESS.")


def install():
    original = NGINX.read_text()
    line = f"        proxy_pass http://unix:{SOCKET}:;"
    modified = original
    if line not in original:
        match = re.search(r"(?m)^    location \^~ /sub/ \{\n(?P<body>(?:[^\n]*\n)*?)^    \}", original)
        if not match:
            raise ValueError("Не найден HTTPS-блок подписок LastOS. Сначала выполни lastos-admin install.")
        body = match["body"]
        configured = re.sub(
            r"(?m)^        try_files \$uri =404;\n",
            line + "\n        proxy_connect_timeout 3s;\n        proxy_read_timeout 8s;\n",
            body,
        )
        if configured == body:
            raise ValueError("Не найден ожидаемый try_files в подписках LastOS")
        modified = original[:match.start("body")] + configured + original[match.end("body"):]
    write(UNIT, """[Unit]
Description=LastVN HTTPS subscription cards
After=local-fs.target

[Service]
RuntimeDirectory=lastvn-subscription
RuntimeDirectoryMode=0755
ExecStart=/usr/local/sbin/lastos-subscriptions serve
Restart=on-failure
ProtectSystem=strict
ProtectHome=true
NoNewPrivileges=true
RestrictAddressFamilies=AF_UNIX

[Install]
WantedBy=multi-user.target
""")
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", SERVICE)
    run("systemctl", "restart", SERVICE)
    for _ in range(30):
        if SOCKET.is_socket():
            break
        time.sleep(0.1)
    else:
        raise OSError("Сервис подписок не открыл локальный сокет")
    write(NGINX, modified)
    try:
        run("nginx", "-t")
        run("systemctl", "reload", "nginx")
    except BaseException:
        write(NGINX, original)
        run("nginx", "-t")
        run("systemctl", "reload", "nginx")
        raise
    print("Карточки LastVN включены на действующих HTTPS-ссылках подписок.")


def serve():
    SOCKET.unlink(missing_ok=True)
    with socketserver.UnixStreamServer(str(SOCKET), Handler) as server:
        os.chown(SOCKET, -1, grp.getgrnam("www-data").gr_gid)
        SOCKET.chmod(0o660)
        server.serve_forever()


def install_ru_split(address):
    if split_profile is None:
        raise ValueError("Установи модуль /usr/local/sbin/lastvn_aeza_split.py")
    relay = IPv4Address(address)
    previous = RU_RELAY.read_text() if RU_RELAY.exists() else None
    write(RU_RELAY, f"{relay}\n", 0o600)
    try:
        install()
    except BaseException:
        if previous is None:
            RU_RELAY.unlink(missing_ok=True)
        else:
            write(RU_RELAY, previous, 0o600)
        raise
    print("Подписка RU → NL доступна с параметром ?format=ru-nl.")


def external_link(raw, index):
    scheme, security = (("vless", "reality"), ("trojan", "tls"))[index]
    value = raw.strip().replace("\\://", "://", 1).partition("#")[0]
    if not value.isascii() or any(ord(char) <= 32 or ord(char) == 127 for char in value):
        raise ValueError("Invalid profile characters")
    url = urlsplit(value)
    query = parse_qs(url.query)
    if (url.scheme != scheme or not url.username or not url.hostname or not url.port
            or query.get("type") != ["tcp"] or query.get("security") != [security]):
        raise ValueError(f"Expected {scheme} TCP {security}")
    return value + "#" + quote(EXTERNAL_LABELS[index], safe="")


def install_external(*, rename=False):
    if not CENTRAL_DE or not Path("/root/lastvn-de.done").exists():
        raise ValueError("Run on central DE only")
    existing = EXTERNAL.read_text().splitlines() if EXTERNAL.is_file() else []
    if existing and (len(existing)<2 or not existing[0].startswith("vless://") or not existing[1].startswith("trojan://")):
        raise ValueError("Unexpected external profile order")
    if rename:
        raw = existing[:2]
        if len(raw) != len(EXTERNAL_LABELS):
            raise ValueError("Expected two external profiles")
    else:
        raw = [getpass.getpass(prompt) for prompt in ("VLESS: ", "Trojan: ")]
    links = [external_link(value, i) for i, value in enumerate(raw)] + existing[2:]
    target = Path("/usr/local/sbin/lastos-subscriptions")
    old = target.read_text()
    previous = EXTERNAL.read_text() if EXTERNAL.exists() else None
    tokens = [line.split()[1] for line in TOKENS.read_text().splitlines() if line.strip()]
    if not tokens or any(not re.fullmatch("[a-f0-9]{32}", token) for token in tokens):
        raise ValueError("Check DE account list")
    try:
        write(EXTERNAL, "\n".join(links) + "\n", 0o600)
        write(target, Path(__file__).read_text(), 0o755)
        run("systemctl", "restart", SERVICE)
        time.sleep(1)
        for token in tokens:
            conn = http.client.HTTPSConnection("lastvn.ru", 443, timeout=8)
            try:
                conn.request("GET", "/sub/" + token, headers={"Accept": "text/plain"})
                response = conn.getresponse()
                rows = [s for s in response.read().decode().splitlines() if s and not s.startswith("#")]
                if response.status != 200 or rows[-len(links):] != links or (DE_ONLY and len(rows) != 5 + len(links)):
                    raise ValueError("DE profile verification failed")
            finally:
                conn.close()
    except BaseException:
        if previous is None:
            EXTERNAL.unlink(missing_ok=True)
        else:
            write(EXTERNAL, previous, 0o600)
        write(target, old, 0o755)
        run("systemctl", "restart", SERVICE)
        raise
    print("DE_EXTRA_OK", len(tokens))


SERVICE = "lastvn-subscription.service"


if __name__ == "__main__":
    try:
        args = sys.argv[1:]
        actions = {"rename-external": lambda: install_external(rename=True), "external": install_external, "install": install, "transports": install_transports, "refresh-cert": sync_certificate}
        if args == ["serve"]:
            serve()
        elif len(args) == 1 and args[0] in actions and os.geteuid() == 0:
            with open("/run/lock/lastos-admin.lock", "a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                actions[args[0]]()
        elif len(args) == 2 and args[0] == "install-ru-split" and os.geteuid() == 0:
            with open("/run/lock/lastos-admin.lock", "a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                install_ru_split(args[1])
        else:
            sys.exit("Установка: lastos-subscriptions install | transports | install-ru-split IPv4_RU (от root)")
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"Ошибка подписок LastVN: {error}")
