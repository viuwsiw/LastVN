"""One-shot DE check. Nothing installed, no live configuration writes."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import struct
import subprocess as sp
import tempfile
import time

BIN = Path('/usr/local/lib/lastvn-gaming/sing-box-1.14.10-linux-amd64')
DIGEST = 'ad30edb02d7341fdadc7ec9d84e4a31206a001c6a6f99347bac3c3d1a18de39a'
USER = 'mama_test'
EDGE = '92.243.74.67'
HOST = 'lastvn.ru'
LOCAL = '127.0.0.1'
DOMAINS = ('lastvn.ru', 'youtube.com', 'whatsapp.com', 'googlevideo.com')
PROVIDERS = (('quad9', '9.9.9.9', 'dns.quad9.net'),
             ('cloudflare', '1.1.1.1', 'cloudflare-dns.com'))


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def config(server, policy, ports):
    hy, = server['inbounds']
    require(hy['type'] == 'hysteria2' and hy['listen'] == EDGE and
            hy['listen_port'] == 19461 and hy['obfs']['type'] == 'salamander', 'EDGE_CHANGED')
    user, = [u for u in hy['users'] if u['name'] == USER]
    tag = 'lastos-limit-' + USER
    meter, = [m for m in server['outbounds'] if m['tag'] == tag]
    require(not policy.get('blocked') and meter['server'] == LOCAL and
            meter['server_port'] == policy['port'] and
            dict(auth_user=[USER], action='route', outbound=tag) in server['route']['rules'],
            'ACCOUNT_ROUTE_CHANGED')
    tunnel = dict(type='hysteria2', tag='pilot', server=EDGE, server_port=19461,
                  tls=dict(enabled=True, server_name=HOST, alpn=['h3']),
                  obfs=hy['obfs'], password=user['password'])
    servers, listeners, rules = [], [], []
    for port, (name, ip, host) in zip(ports, PROVIDERS, strict=True):
        listeners.append(dict(type='direct', tag=name, listen=LOCAL, listen_port=port, network='udp'))
        servers.append(dict(type='https', tag=name, server=ip, server_port=443,
                            path='/dns-query', tls=dict(enabled=True, server_name=host), detour='pilot'))
        rules.append(dict(inbound=[name], domain=list(DOMAINS), action='route', server=name))
    rules.append(dict(action='reject'))
    return dict(log=dict(disabled=True), inbounds=listeners, outbounds=[tunnel],
                dns=dict(servers=servers, rules=rules, disable_cache=True),
                route=dict(rules=[dict(action='hijack-dns')]))


def probe(port, domain):
    ident = secrets.randbits(16)
    q = b''.join(bytes([len(s)]) + s.encode('ascii') for s in domain.split('.')) + b'\0\0\1\0\1'
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(4)
        sock.connect((LOCAL, port))
        start = time.monotonic()
        sock.send(struct.pack('!6H', ident, 256, 1, 0, 0, 0) + q)
        data = sock.recv(65535)
    rid, flags, questions, answers, _, _ = struct.unpack('!6H', data[:12])
    require(rid == ident and flags & 0xfa0f == 0x8000 and questions == 1 and
            data[12:12+len(q)].lower() == q and answers > 0, 'DNS_RESPONSE')
    return round(1000 * (time.monotonic() - start))


def run(binary, cfg, ports):
    # stdin keeps secrets off disk. Independent deadline also covers a lost VNC session.
    opts = dict(user='nobody', group='nogroup', extra_groups=[]) if os.getuid() == 0 else {}
    with sp.Popen(['/usr/bin/timeout', '-k', '2', '50', str(binary), 'run', '-c', 'stdin'],
                  stdin=sp.PIPE, stdout=sp.DEVNULL, stderr=sp.DEVNULL, cwd='/',
                  env={'PATH':'/usr/bin:/bin'}, **opts) as child:
        try:
            child.stdin.write(json.dumps(cfg).encode())
            child.stdin.close()
            time.sleep(.6)
            failed = False
            for domain in DOMAINS:
                for port, (name, _, _) in zip(ports, PROVIDERS, strict=True):
                    require(child.poll() is None, 'CLIENT_EXIT')
                    try:
                        print(name, domain, probe(port, domain), 'ms', flush=True)
                    except (OSError, RuntimeError, struct.error):
                        print(name, domain, 'FAILED', flush=True)
                        failed = True
            require(not failed, 'INCOMPLETE')
        finally:
            child.terminate()
            child.wait()


def main():
    require(os.getuid() == 0 and Path('/etc/lastvn-central-de').is_file(), 'DE_ROOT_ONLY')
    require(not BIN.is_symlink() and BIN.stat().st_uid == 0 and
            hashlib.sha256(BIN.read_bytes()).hexdigest() == DIGEST, 'BINARY_CHANGED')
    snap = Path('/run/lastvn-data/accounts.json')
    require(0 <= time.time()-snap.stat().st_mtime < 30 and
            json.loads(snap.read_bytes())[USER]['active'], 'ACCOUNT_NOT_READY')
    server = json.loads(Path('/run/lastvn-salamander/server.json').read_bytes())
    limits = Path('/etc/lastos-limits.json')
    with socket.socket(type=socket.SOCK_DGRAM) as a, socket.socket(type=socket.SOCK_DGRAM) as b:
        a.bind((LOCAL, 0))
        b.bind((LOCAL, 0))
        ports = [s.getsockname()[1] for s in (a, b)]
        cfg = config(server, json.loads(limits.read_bytes())[USER], ports)
    os.umask(0o077)
    dest = Path(tempfile.mkdtemp(prefix='lastvn-before-dns-', dir='/root'))
    for src in (limits, Path('/etc/resolv.conf'), Path('/etc/systemd/resolved.conf'),
                Path('/usr/local/etc/xray/config.json'), Path('/etc/lastvn-hq.json'),
                Path('/usr/local/sbin/lastos-subscriptions'), Path('/opt/lastvn-gaming/salamander.py')):
        if src.is_file():
            (dest/src.name).write_bytes(src.read_bytes())
    print('DE_SNAPSHOT', dest, flush=True)
    run(BIN, cfg, ports)
    print('DNS_PILOT_OK')


if __name__ == '__main__':
    signal.signal(signal.SIGHUP, signal.default_int_handler)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        main()
    except RuntimeError as err:
        raise SystemExit('DNS_PILOT_FAILED ' + str(err))
    except (Exception, KeyboardInterrupt) as err:
        raise SystemExit('DNS_PILOT_FAILED ' + type(err).__name__)
