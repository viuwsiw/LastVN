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


def stable_media(nick, token, folder=Path('/run/lastvn-salamander')):
    import hashlib
    import os
    import re
    import time
    from urllib.parse import parse_qs, urlsplit
    path = folder/'links.json'
    with path.open('rb') as f:
        if not 0 <= time.time()-os.fstat(f.fileno()).st_mtime < 30:
            raise ValueError('STALE_GAMING')
        key = hashlib.sha256((nick+'\0'+token).encode()).hexdigest()
        links = json.load(f).get(key)
    if not isinstance(links, list) or not links:
        raise ValueError('NO_GAMING_ACCOUNT')
    url = urlsplit(links[0])
    q = parse_qs(url.query, strict_parsing=True)
    mask = q.pop('obfs-password', [])
    if not (url.scheme=='hysteria2' and url.hostname=='92.243.74.67' and url.port==19461
            and url.password is None and re.fullmatch('[a-f0-9]{64}', url.username or '')
            and len(mask)==1 and re.fullmatch('[a-f0-9]{64}', mask[0])
            and q==dict(sni=['lastvn.ru'], alpn=['h3'], insecure=['0'], obfs=['salamander'])):
        raise ValueError('GAMING_LINK_CHANGED')
    return dict(tag='media', protocol='hysteria',
                settings=dict(address=url.hostname, port=url.port, version=2),
                streamSettings=dict(network='hysteria', security='tls',
                    tlsSettings=dict(serverName='lastvn.ru', alpn=['h3']),
                    hysteriaSettings=dict(version=2, auth=url.username),
                    finalmask=dict(udp=[dict(type='salamander', settings=dict(password=mask[0]))])))


def lastvn_stable(uid, settings, media=None):
    from uuid import UUID
    host = settings['hostname']
    path = settings['path']
    auth = settings.get('hysteria_auth')
    if not (re.fullmatch(r'[A-Za-z0-9.-]+', host) and path.startswith('/') and
            (media is not None or isinstance(auth, str) and auth)):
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
    if media is None:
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
                media = stable_media(nick, token) if USE_GAMING else None
                doc = lastvn_stable(uid, json.loads(TRANSPORTS.read_bytes()), media)
                info = app_metadata(nick, used, quota, rate, uploaded=uploaded, ru_split=doc["remarks"])
            except (OSError, ValueError, TypeError, KeyError, AttributeError, StopIteration):
                self.answer(503, b"Profile unavailable", "text/plain")
                return
            self.answer(200, json.dumps(doc).encode(), "application/json", info)
            return
'''


def patch(src, token, nick, uid, gaming=False):
    require(src.count(ANCHOR)==src.count(MARK)==1 and 'lastvn_stable' not in src and
            'nick = account_for(token)' in src[:src.index(ANCHOR)] and
            'formats = parse_qs(location.query' in src[:src.index(ANCHOR)], 'UNKNOWN_HANDLER')
    hook = HOOK.replace('USE_GAMING', str(bool(gaming))).replace('PILOT_HASH', hashlib.sha256(token.encode()).hexdigest())
    hook = hook.replace('OWNER_HASH', hashlib.sha256((nick+'\0'+uid).encode()).hexdigest())
    updated = src.replace(MARK, inspect.getsource(stable_media)+'\n\n'+inspect.getsource(lastvn_stable)+'\n\n'+MARK).replace(ANCHOR, hook+ANCHOR)
    compile(updated, str(SUB), 'exec')
    return updated


def validate(cfg, nick, doc):
    for out, tag in zip(doc['outbounds'], ['lastvn-tls-ws', 'lastvn-hysteria']):
        if tag=='lastvn-hysteria' and out['protocol']=='hysteria':
            continue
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


def validate_gaming(server, media, nick, policy):
    hy, = server['inbounds']
    stream = media['streamSettings']
    tag = 'lastos-limit-'+nick
    require(hy['type']=='hysteria2' and hy['listen']==media['settings']['address']
            and hy['listen_port']==media['settings']['port'] and hy['tls']['enabled']
            and hy['obfs']==dict(type='salamander',password=stream['finalmask']['udp'][0]['settings']['password']),
            'GAMING_ENDPOINT_CHANGED')
    password = stream['hysteriaSettings']['auth']
    require([u['name'] for u in hy['users'] if u['password']==password]==[nick], 'GAMING_OWNER_MISMATCH')
    meters = [o for o in server['outbounds'] if o['tag']==tag]
    require(len(meters)==1 and meters[0]['server']=='127.0.0.1' and meters[0]['server_port']==policy['port']
            and dict(auth_user=[nick],action='route',outbound=tag) in server['route']['rules'],
            'GAMING_METER_MISMATCH')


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
    policy = json.loads(Path('/etc/lastos-limits.json').read_bytes())[nick]
    require(not policy.get('blocked'), 'BLOCKED')
    cfg = json.loads(Path('/usr/local/etc/xray/config.json').read_bytes())
    gaming = not any(i.get('tag')=='lastvn-hysteria' for i in cfg['inbounds'])
    media = None
    if gaming:
        folder = Path('/run/lastvn-salamander')
        require((folder/'links.json').is_file() and (folder/'server.json').is_file(), 'GAMING_NOT_READY')
        try:
            media = stable_media(nick, token, folder)
        except (ValueError, TypeError, OSError, AttributeError):
            raise RuntimeError('GAMING_LINK_UNAVAILABLE') from None
        validate_gaming(json.loads((folder/'server.json').read_bytes()), media, nick, policy)
    expected = lastvn_stable(uid, json.loads(Path('/etc/lastos-transports.json').read_bytes()), media)
    validate(cfg, nick, expected)
    port = expected['outbounds'][1]['settings']['port']
    rows = sp.check_output(['ss','-Hlunp','sport','=',str(port)],text=True,timeout=5)
    if gaming:
        pid = sp.check_output(['systemctl','show','-p','MainPID','--value','hysteria-lastvn-salamander.service'],
                              text=True, timeout=5).strip()
        require(pid.isdigit() and pid!='0' and any(f'pid={pid},' in r and '92.243.74.67:19461' in r
                                                  for r in rows.splitlines()), 'GAMING_NOT_LISTENING')
        print('STABLE_GAMING_OWNER_METER_OK')
    else:
        require('xray' in rows, 'QUIC_NOT_LISTENING')
    with tempfile.TemporaryDirectory(dir='/root') as tmp:
        path = Path(tmp)/'profile.json'
        path.write_text(json.dumps(expected))
        check = sp.run(['/usr/local/bin/xray','run','-test','-c',str(path)],timeout=10,capture_output=True)
        require(check.returncode==0, 'XRAY_PROFILE_REJECTED')
    if ROOT.exists() and (ROOT/'after').read_bytes()==before:
        require(json.loads(request(token,'?format=stable'))==expected,'DIFFERENT_PILOT')
        print('STABLE_ALREADY_ACTIVE')
        return
    after = patch(before.decode(), token, nick, uid, gaming).encode()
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
