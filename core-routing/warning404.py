"""DE-only warning page and visible-domain policy for the metered gateway."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
NG = Path('/etc/nginx/conf.d')
GW = Path('/etc/lastos-limits-egress.json')
BACK = Path('/root/lastvn-warning404-v1')
TAG = 'lastvn-warning404'
DEST = '127.0.0.1:29445'
URL = 'https://lastvn.ru/warning404'
WORDS = ('torrent', 'торрент', 'тор', 'tor', 'наркотики', 'narcs', 'drugs',
         'всу', 'вс рф', 'зсу', 'поддержать всу', 'контракт сво')


def patterns():
    # DNS names can carry a phrase as one label or several, never with spaces.
    labels = set()
    for word in WORDS:
        for sep in ('-', '.', ''):
            host = word.replace(' ', sep)
            labels.add(host)
            labels.add(host.encode('idna').decode('ascii'))
    literal = '|'.join(sorted(x.replace('.', r'\.') for x in labels))
    return ['regexp:(?i)(^|[.-])(' + literal + ')([.-]|$)',
            'regexp:(?i)(torrent|торрент|наркотики|narcs|drugs)']


def gateway(body):
    cfg = json.loads(body)
    rules = cfg['routing']['rules']
    outs = cfg['outbounds']
    if [o.get('protocol') for o in outs if o.get('tag') == 'block'] != ['blackhole']:
        raise ValueError('Expected block outbound')
    if not any(r.get('outboundTag') == 'ru-v4' and 'domain:ru' in r.get('domain', []) for r in rules):
        raise ValueError('Unknown gateway')
    out = dict(tag=TAG, protocol='freedom', settings=dict(redirect=DEST))
    pair = [dict(type='field', domain=patterns(), network=network, port=port, outboundTag=tag)
            for network, port, tag in [('tcp', '80', TAG), ('tcp,udp', '443', 'block')]]
    # Preserve portal pins and existing safety guards ahead of the first ordinary exit.
    i = next(i for i,r in enumerate(rules) if r.get('outboundTag') in ('direct','ru-v4',TAG))
    matches = [o for o in outs if o.get('tag') == TAG]
    if matches or any(r.get('outboundTag') == TAG for r in rules):
        if matches == [out] and rules[i:i+2] == pair:
            return body
        raise ValueError('Conflicting warning route')
    rules[i:i] = pair
    outs.append(out)
    return (json.dumps(cfg, ensure_ascii=False, indent=2)+'\n').encode()


def website(body, listener):
    html = (HERE.parent/'portal/warning404.html').read_text(encoding='utf-8')
    if any(c in html for c in ("'", '$', '\\')) or len(html.encode()) > 3600:
        raise ValueError('Page cannot be embedded in nginx')
    location = """    location = /warning404 {
        default_type text/html;
        charset utf-8;
        access_log off;
        add_header Cache-Control no-store always;
        add_header X-Robots-Tag "noindex, nofollow, noarchive" always;
        add_header Referrer-Policy no-referrer always;
        add_header Content-Security-Policy "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'" always;
        return 200 '%s';
    }
""" % html
    server = """
server {
    listen %s;
    server_name _;
    access_log off;
    error_log /dev/null crit;
    add_header Cache-Control no-store always;
    add_header Referrer-Policy no-referrer always;
    return 303 %s;
}
""" % (DEST, URL) if listener else ''
    text = body.decode()
    anchors = []
    for server_block in re.finditer(r'(?ms)^[ \t]*server\s*\{.*?(?=^[ \t]*server\s*\{|\Z)',text):
        block = server_block.group()
        if not re.search(r'(?m)^\s*server_name\s+lastvn\.ru\s*;', block):
            continue
        for route in re.finditer(r'(?m)^[ \t]*location\s*=\s*/(?:vpn)?\s*\{([^{}]*)\}', block):
            if (re.search(r'\broot\s+/opt/lastvn-portal\s*;',route[1]) and
                    re.search(r'\btry_files\s+/index\.html\s+=404\s*;',route[1])):
                anchors.append(server_block.start()+route.start())
    if len(anchors) != 1:
        raise ValueError('Unknown LastVN host')
    offset = anchors[0]
    if '/warning404' in text or DEST in text:
        if text[:offset].endswith(location) and text.endswith(server):
            return body
        raise ValueError('Conflicting nginx configuration')
    return (text[:offset]+location+text[offset:]+server).encode()


def plan(files):
    hosts = [p for p in files if p != GW]
    if not hosts:
        raise ValueError('LastVN nginx host not found')
    return {**{p:website(files[p], i == 0) for i,p in enumerate(hosts)}, GW:gateway(files[GW])}


def run(*cmd):
    subprocess.run(cmd, check=True, timeout=60, stdout=subprocess.DEVNULL)


def check_fragment():
    sample = b'''server {
    listen 127.0.0.1:29444;
    server_name lastvn.ru;
    location = / { root /opt/lastvn-portal; try_files /index.html =404; }
}
'''
    with tempfile.TemporaryDirectory() as tmp:
        conf = Path(tmp)/'nginx.conf'
        conf.write_bytes(b'events {}\nhttp {\n'+website(sample, True)+b'\n}\n')
        run('nginx','-t','-q','-c',str(conf))


def install(action):
    import de_dual as de
    from portal_alt import validate
    from split_policy import safe_input
    hosts = [NG/n for n in ('lastvn-domain.conf','lastvn-domain-direct.conf') if (NG/n).exists()]
    paths = hosts+[GW]
    for p in paths:
        safe_input(p)
    before = {p:p.read_bytes() for p in paths}
    if BACK.is_symlink() or (BACK.exists() and (BACK.stat().st_uid or BACK.stat().st_mode & 0o077)):
        raise ValueError('Unsafe backup')
    if action == 'rollback':
        after = {p:(BACK/p.name).read_bytes() for p in paths}
        if plan(after) != before:
            raise ValueError('Configuration changed since installation')
    else:
        after = plan(before)
    os.environ['XRAY_LOCATION_ASSET'] = '/usr/local/share/xray'
    validate(GW, after[GW])
    run('nginx','-t','-q')
    if action != 'rollback':
        check_fragment()
    if not de.ready(GW):
        raise RuntimeError('Gateway unavailable')
    if before == after:
        print('UNCHANGED')
        return
    if action != 'rollback':
        if BACK.exists() or any(before[p] == after[p] for p in paths):
            raise ValueError('Existing snapshot or partial installation')
        if subprocess.check_output(['ss','-Hlt','sport = :29445']).strip():
            raise ValueError('Port 29445 in use')
        if action == 'check':
            print('CHECK_OK')
            return
        with tempfile.TemporaryDirectory(dir=BACK.parent) as tmp:
            for p,b in before.items():
                (Path(tmp)/p.name).write_bytes(b)
            Path(tmp).rename(BACK)
    written = []
    try:
        for p in paths:
            if p.read_bytes() != before[p]:
                raise ValueError('Concurrent update')
            de.atomic(p, after[p])
            written.append(p)
        if any(p.read_bytes() != after[p] for p in paths):
            raise ValueError('Concurrent update')
        run('nginx','-t','-q')
        run('systemctl','reload','nginx')
        if action == 'apply':
            probe()
        de.restart([GW])
    except BaseException:
        for p in reversed(written):
            if p.read_bytes() == after[p]:
                de.atomic(p, before[p])
        if written:
            run('nginx','-t','-q')
            run('systemctl','reload','nginx')
            if GW in written:
                de.restart([GW])
        if action == 'apply' and all(p.read_bytes()==before[p] for p in paths):
            BACK.rename(str(BACK)+'.failed-'+os.urandom(5).hex())
        raise
    if action == 'rollback':
        BACK.rename(str(BACK)+'.restored-'+os.urandom(5).hex())
    print(action, 'OK')


def probe():
    import http.client
    import time
    for _ in range(10):
        conn = http.client.HTTPConnection(DEST, timeout=2)
        try:
            conn.request('GET','/test',headers={'Host':'torrent.example'})
            response = conn.getresponse()
            if response.status == 303 and response.getheader('Location') == URL:
                return
        except OSError:
            pass
        finally:
            conn.close()
        time.sleep(.25)
    raise RuntimeError('Redirect unavailable')


if __name__ == '__main__':
    import fcntl
    parser = argparse.ArgumentParser()
    parser.add_argument('action',choices=['check','apply','rollback'])
    args = parser.parse_args()
    if os.geteuid():
        sys.exit('DE root required')
    os.umask(0o077)
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
        install(args.action)
