"""DE: opt in one subscription to a separate Stable JSON feed."""
import base64
import fcntl
import hashlib
import inspect
import json
import os
from pathlib import Path
import re
import runpy
import signal
import subprocess as sp
import sys
import tempfile
from urllib.parse import urlsplit

ops = runpy.run_path(str(Path(__file__).with_name('dns_prod.py')))
require, save, request, restart, SUB = (ops[k] for k in ('require','save','request','restart','SUB'))
ROOT = Path('/root/lastvn-stable-v1')
ANCHOR = '        if "ru-nl" in formats:'
MARK = 'class Handler(BaseHTTPRequestHandler):'


def lastvn_stable(uid, settings):
    from uuid import UUID
    host = settings['hostname']
    path = settings['path']
    auth = settings['hysteria_auth']
    if not (re.fullmatch(r'[A-Za-z0-9.-]+', host) and path.startswith('/') and
            isinstance(auth, str) and auth):
        raise ValueError('Invalid transport')
    def outbound(tag, port, stream):
        if not 0 < int(port) < 65536:
            raise ValueError('Invalid port')
        return dict(tag=tag, protocol='vless', streamSettings=stream,
                    settings=dict(address='92.243.74.67', port=int(port),
                                  id=str(UUID(uid)), encryption='none'))
    ws = outbound('ws', settings['tls_port'], dict(network='ws', security='tls',
                  tlsSettings=dict(serverName=host, alpn=['http/1.1']),
                  wsSettings=dict(host=host, path=path)))
    media = outbound('media', settings['hysteria_port'], dict(network='hysteria', security='tls',
                     tlsSettings=dict(serverName=host, alpn=['h3']),
                     hysteriaSettings=dict(version=2, auth=auth)))
    domains = ['domain:'+d for d in ('telemost.yandex.ru','zoom.us','facetime.apple.com','telegram.org')]
    return dict(remarks='🇩🇪 LastVN | Stable',
                inbounds=[dict(protocol='socks', listen='127.0.0.1', port=10808, settings=dict(udp=True))],
                outbounds=[ws, media], routing=dict(domainStrategy='AsIs', rules=[
                    dict(type='field', network='udp', domain=domains, outboundTag='media'),
                    dict(type='field', network='tcp,udp', outboundTag='ws')]))


HOOK = '''        if "stable" in formats:
            from hashlib import sha256
            if (not CENTRAL_DE or split or location.query != "format=stable" or
                    sha256(token.encode()).hexdigest() != "PILOT_HASH"):
                self.answer(404, b"Not found", "text/plain")
                return
            try:
                policy = json.loads(POLICY.read_bytes())[nick]
                uid = direct_profile(profile.strip()).username
                if policy.get("blocked") or sha256((nick+"\\0"+uid).encode()).hexdigest() != "OWNER_HASH":
                    self.answer(403, b"Unavailable", "text/plain")
                    return
                doc = lastvn_stable(uid, json.loads(TRANSPORTS.read_bytes()))
                info = app_metadata(nick, used, quota, rate, uploaded=uploaded, ru_split=doc["remarks"])
            except (OSError, ValueError, TypeError, KeyError, AttributeError, StopIteration):
                self.answer(503, b"Profile unavailable", "text/plain")
                return
            self.answer(200, json.dumps(doc).encode(), "application/json", info)
            return
'''


def patch(src, token, nick, uid):
    require(src.count(ANCHOR)==src.count(MARK)==1 and 'lastvn_stable' not in src and
            'nick = account_for(token)' in src[:src.index(ANCHOR)] and
            'formats = parse_qs(location.query' in src[:src.index(ANCHOR)], 'UNKNOWN_HANDLER')
    hook = HOOK.replace('PILOT_HASH', hashlib.sha256(token.encode()).hexdigest())
    hook = hook.replace('OWNER_HASH', hashlib.sha256((nick+'\0'+uid).encode()).hexdigest())
    updated = src.replace(MARK, inspect.getsource(lastvn_stable)+'\n\n'+MARK).replace(ANCHOR, hook+ANCHOR)
    compile(updated, str(SUB), 'exec')
    return updated


def validate(cfg, nick, doc):
    for out, tag in zip(doc['outbounds'], ['lastvn-tls-ws', 'lastvn-hysteria']):
        nodes = [i for i in cfg['inbounds'] if i.get('tag') == tag]
        require(len(nodes)==1 and nodes[0]['protocol']=='vless', 'MISSING_'+tag)
        node = nodes[0]
        require(any(c.get('id')==out['settings']['id'] and c.get('email')==nick
                    for c in node['settings']['clients']), 'OWNER_MISMATCH_'+tag)
        stream = node['streamSettings']
        require(stream['network']==out['streamSettings']['network'], 'NETWORK_MISMATCH')
        if tag=='lastvn-tls-ws':
            require(stream['wsSettings']['path']==out['streamSettings']['wsSettings']['path'], 'WS_PATH')
        else:
            require(int(node['port'])==out['settings']['port'] and stream['security']=='tls' and
                    stream['hysteriaSettings']['auth']==out['streamSettings']['hysteriaSettings']['auth']
                    and stream['hysteriaSettings']['version']==2, 'QUIC_SETTINGS')


def deploy():
    require(os.getuid()==0 and Path('/etc/lastvn-central-de').is_file(), 'DE_ROOT_ONLY')
    require(not SUB.is_symlink() and SUB.stat().st_uid==0, 'UNSAFE_HANDLER')
    os.umask(0o077)
    lock = open('/run/lock/lastos-admin.lock','a')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    before = SUB.read_bytes()
    if sys.argv[1:] == ['rollback']:
        require(before == (ROOT/'after').read_bytes(), 'HANDLER_CHANGED')
        save((ROOT/'before').read_bytes())
        restart()
        print('STABLE_ROLLED_BACK')
        return
    require(sys.argv[1:] == ['apply'], 'USE_APPLY_OR_ROLLBACK')
    nick = input('LastVN login: ').strip()
    entries = Path('/usr/local/etc/xray/lastvn.tokens').read_text().splitlines()
    matches = [s.split()[1] for s in entries if len(s.split())==2 and s.split()[0]==nick]
    require(len(matches)==1 and re.fullmatch('[a-f0-9]{32}', matches[0]), 'LOGIN_NOT_FOUND')
    token = matches[0]
    old = request(token, '?format=profile')
    raw = (Path('/var/www/lastvn/sub')/token).read_bytes().strip()
    uid = next(urlsplit(s).username for s in base64.b64decode(raw,validate=True).decode().splitlines()
               if s.startswith('vless://'))
    require(not json.loads(Path('/etc/lastos-limits.json').read_bytes())[nick].get('blocked'), 'BLOCKED')
    expected = lastvn_stable(uid, json.loads(Path('/etc/lastos-transports.json').read_bytes()))
    validate(json.loads(Path('/usr/local/etc/xray/config.json').read_bytes()), nick, expected)
    port = expected['outbounds'][1]['settings']['port']
    require(b'xray' in sp.check_output(['ss','-Hlunp','sport','=',str(port)]), 'QUIC_NOT_LISTENING')
    with tempfile.TemporaryDirectory(dir='/root') as tmp:
        path = Path(tmp)/'profile.json'
        path.write_text(json.dumps(expected))
        sp.run(['/usr/local/bin/xray','run','-test','-c',str(path)],timeout=10,check=True,capture_output=True)
    if ROOT.exists() and (ROOT/'after').read_bytes()==before:
        require(json.loads(request(token,'?format=stable'))==expected,'DIFFERENT_PILOT')
        print('STABLE_ALREADY_ACTIVE')
        return
    after = patch(before.decode(), token, nick, uid).encode()
    if ROOT.exists():
        require((ROOT/'before').read_bytes()==before and (ROOT/'after').read_bytes()==after,'BACKUP_EXISTS')
    else:
        with tempfile.TemporaryDirectory(dir='/root') as tmp:
            folder = Path(tmp)/'snapshot'
            folder.mkdir()
            (folder/'before').write_bytes(before)
            (folder/'after').write_bytes(after)
            for name in ('stable_prod.py','dns_prod.py'):
                (folder/name).write_bytes(Path(__file__).with_name(name).read_bytes())
            folder.rename(ROOT)
    activate(before, after, token, old, expected)


def activate(before, after, token, old, expected):
    require(SUB.read_bytes()==before, 'HANDLER_CHANGED')
    try:
        save(after)
        restart()
        require(request(token,'?format=profile')==old, 'NORMAL_FEED_CHANGED')
        require(json.loads(request(token,'?format=stable'))==expected, 'STABLE_MISMATCH')
    except BaseException:
        if SUB.read_bytes()==after:
            save(before)
            restart()
            require(request(token,'?format=profile')==old, 'ROLLBACK_CHECK_FAILED')
            print('STABLE_ROLLED_BACK')
        raise
    print('STABLE_LOCAL_OK  append ?format=stable to the original subscription URL')


if __name__ == '__main__':
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        deploy()
    except RuntimeError as err:
        raise SystemExit(str(err))
    except BaseException as err:
        raise SystemExit('STABLE_FAILED '+type(err).__name__)
