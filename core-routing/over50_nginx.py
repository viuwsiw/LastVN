"""Dedicated RU TLS path to the authenticated DE WebSocket inbound via lv-ru6."""
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import time

from link_pace import DE, RU, need, run

HOST = '193-233-250-22.sslip.io'
PUBLIC6 = '2a14:a084:20ad::2'
PUBLIC4 = '193.233.250.22'
PORT = 19450
PATH = '/lastvn-over50gb'
INNER_PORT = 11091
BACKEND = 16201
RU_SITE = Path('/etc/nginx/conf.d/lastvn-direct-ws.conf')
WS_SITE = Path('/etc/nginx/conf.d/lastvn-ws.conf')
XRAY = Path('/usr/local/etc/xray/config.json')
# Not under conf.d: absence of lv-ru6 must never break DE's main web server.
DE_SITE = Path('/etc/nginx/lastvn-over50.conf')
UNIT = 'lastvn-over50.service'
DE_UNIT = Path('/etc/systemd/system') / UNIT


def backend(cfg, site):
    rows = [i for i in cfg['inbounds'] if str(i.get('port')) == str(BACKEND)]
    need(len(rows) == 1, 'CHECK_DE_WS_INBOUND')
    node, = rows
    stream = node.get('streamSettings', {})
    settings = node.get('settings', {})
    ws = stream.get('wsSettings', {})
    clients = settings.get('clients', [])
    need(node.get('listen') == '127.0.0.1' and node.get('protocol') == 'vless' and
         stream.get('network') == 'ws' and stream.get('security', 'none') == 'none' and
         not ws.get('acceptProxyProtocol') and clients and all(c.get('id') for c in clients),
         'CHECK_DE_VLESS_BACKEND')
    path = ws.get('path', '')
    names = re.findall(r'(?m)^\s*server_name\s+([a-z0-9.-]+)\s*;', site)
    need(re.fullmatch(r'/[A-Za-z0-9_/-]+', path) and '//' not in path and
         names == ['92-243-74-67.sslip.io'] and ws.get('host', '') in ('', names[0]),
         'CHECK_DE_WS_HOST_PATH')
    matches = re.findall(r'(?m)^\s*location\s+=\s+' + re.escape(path) + r'\s*\{([^{}]*)\}', site)
    need(len(matches) == 1 and
         re.search(r'(?m)^\s*proxy_pass\s+http://127\.0\.0\.1:' + str(BACKEND) + r';', matches[0]) and
         re.search(r'(?m)^\s*proxy_set_header\s+Upgrade\s+\$http_upgrade;', matches[0]),
         'CHECK_DE_WS_LOCATION')
    return names[0], path


def location(internal, upstream, host):
    acl = f'allow {RU}/128;\n        deny all;\n        ' if internal else ''
    # Explicit header allowlist at both hops. Never copy a client address,
    # cookies or authorization headers. Xray retains its existing UUID checks.
    return f'''    location = {PATH} {{
        {acl}access_log off;
        if ($request_method != GET) {{ return 405; }}
        if ($request_uri != {PATH}) {{ return 404; }}
        if ($http_upgrade !~* "^websocket$") {{ return 400; }}
        if ($http_connection !~* "(^|,)[ ]*upgrade[ ]*(,|$)") {{ return 400; }}
        if ($http_sec_websocket_version != 13) {{ return 400; }}
        if ($http_sec_websocket_key !~ "^[a-zA-Z0-9+/]{{22}}==$") {{ return 400; }}
        proxy_pass {upstream};
        proxy_pass_request_headers off;
        proxy_pass_request_body off;
        proxy_http_version 1.1;
        proxy_set_header Host {host};
        proxy_set_header Upgrade websocket;
        proxy_set_header Connection upgrade;
        proxy_set_header Sec-WebSocket-Key $http_sec_websocket_key;
        proxy_set_header Sec-WebSocket-Version 13;
        proxy_set_header Sec-WebSocket-Protocol $http_sec_websocket_protocol;
        proxy_buffering off;
        proxy_buffer_size 64k;
        proxy_buffers 4 64k;
        proxy_connect_timeout 5s;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }}
'''


def ru_site(body):
    text = body.decode()
    need(len(re.findall(r'(?m)^\s*server\s*\{', text)) == 1 and
         re.findall(r'(?m)^\s*server_name\s+([^;]+);', text) == [HOST] and
         re.search(r'(?m)^\s*listen\s+' + str(PORT) + r'\s+ssl\b', text),
         'CHECK_RU_TLS_SITE')
    anchor = re.search(r'(?m)^[ \t]*location\s+=\s+/lastvn-wg6\s*\{', text)
    need(anchor and PATH not in text, 'CUSTOM_RU_LOCATION_PRESERVED')
    block = location(False, f'http://[{DE}]:{INNER_PORT}{PATH}', HOST)
    return (text[:anchor.start()] + block + text[anchor.start():]).encode()


def de_site(cfg, site):
    host, path = backend(cfg, site)
    block = location(True, f'http://127.0.0.1:{BACKEND}{path}', host)
    return f'''daemon off;
master_process off;
pid nginx.pid;
error_log stderr warn;
events {{ worker_connections 4096; }}
http {{
    access_log off;
    server_tokens off;
    client_body_temp_path body;
    proxy_temp_path proxy;
    fastcgi_temp_path fastcgi;
    uwsgi_temp_path uwsgi;
    scgi_temp_path scgi;
    server {{
        listen [{DE}]:{INNER_PORT};
        server_name {HOST};
{block}        location / {{ return 404; }}
    }}
}}
'''.encode()


def de_unit():
    args = '-e stderr -p /run/lastvn-over50/ -c %d/relay.conf'
    return f'''[Unit]
Description=LastVN private WebSocket gateway over lv-ru6
After=wg-quick@lv-ru6.service xray.service
Requires=wg-quick@lv-ru6.service
PartOf=wg-quick@lv-ru6.service

[Service]
Type=exec
DynamicUser=yes
RuntimeDirectory=lastvn-over50
RuntimeDirectoryMode=0700
LoadCredential=relay.conf:{DE_SITE}
ExecStartPre=/usr/sbin/nginx -t -q {args}
ExecStart=/usr/sbin/nginx {args}
Restart=on-failure
RestartSec=3s
TimeoutStopSec=10s
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictNetworkInterfaces=lo lv-ru6
CapabilityBoundingSet=
UMask=0077

[Install]
WantedBy=multi-user.target
'''.encode()


def changes(de):
    if de:
        return {DE_SITE: de_site(json.loads(XRAY.read_bytes()), WS_SITE.read_text()),
                DE_UNIT: de_unit()}
    return {RU_SITE: ru_site(RU_SITE.read_bytes())}


def deactivate():
    run('systemctl', 'disable', '--now', UNIT)


def activate(de, rollback=False):
    if not de:
        run('nginx', '-t', '-q')
        run('systemctl', 'reload', 'nginx')
        need(run('systemctl', 'is-active', 'nginx') == 'active', 'INACTIVE_NGINX')
        return
    run('systemctl', 'daemon-reload')
    if rollback:
        return
    run('systemctl', 'enable', '--now', UNIT)
    for _ in range(40):
        if f'[{DE}]:{INNER_PORT}' in run('ss', '-Hln6t', f'sport = :{INNER_PORT}'):
            need(run('systemctl', 'is-active', UNIT) == 'active', 'INACTIVE_OVER50')
            return
        time.sleep(.25)
    raise RuntimeError('CHECK_PRIVATE_LISTENER')


def upgrade(address, port, tls):
    key = base64.b64encode(os.urandom(16)).decode()
    expected = base64.b64encode(hashlib.sha1((key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
    with socket.create_connection((address, port), timeout=7) as raw:
        if tls:
            ctx = ssl.create_default_context()
            ctx.set_alpn_protocols(['http/1.1'])
            channel = ctx.wrap_socket(raw, server_hostname=HOST)
        else:
            channel = raw
        with channel:
            channel.sendall((f'GET {PATH} HTTP/1.1\r\nHost: {HOST}\r\nConnection: Upgrade\r\n'
                             f'Upgrade: websocket\r\nSec-WebSocket-Key: {key}\r\n'
                             'Sec-WebSocket-Version: 13\r\n\r\n').encode())
            with http.client.HTTPResponse(channel) as res:
                res.begin()
                need(res.status == 101 and res.getheader('Upgrade', '').lower() == 'websocket'
                     and res.getheader('Sec-WebSocket-Accept') == expected, 'OVER50_WS_FAILED')


def verify_internal():
    upgrade(DE, INNER_PORT, False)


def verify(de):
    # RU checks its own TLS frontend. DE uses the public address pinned by
    # ru6-ws.py. Both require a trusted certificate for the actual RU SNI.
    for attempt in range(5):
        try:
            if de:
                try:
                    upgrade(PUBLIC6, PORT, True)
                except ssl.SSLError:
                    raise
                except OSError:
                    upgrade(PUBLIC4, PORT, True)
            else:
                upgrade('127.0.0.1', PORT, True)
            return
        except ssl.SSLCertVerificationError:
            raise
        except (RuntimeError, OSError, http.client.HTTPException):
            if attempt == 4:
                raise
            time.sleep(.5)
