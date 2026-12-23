"""Upgrade the installed Stable pilot. No VPN or database writes."""
import base64
import fcntl
import hashlib
import http.client
import inspect
import json
import os
from pathlib import Path
import re
import runpy
import signal
import socket
import subprocess
import sys
import tempfile
import time

pilot = runpy.run_path(str(Path(__file__).with_name('stable_prod.py')))
require, save, restart, SUB = (pilot[k] for k in ('require','save','restart','SUB'))
ROOT = Path('/root/lastvn-stable-existing')
DESCRIPTION = 'Для стабильной работы, пожалуйста, пользуйтесь клиентом INCY и не забывайте его обновлять!'
ENCODED = 'base64:' + base64.b64encode(DESCRIPTION.encode()).decode('ascii')
MARK = 'class Handler(BaseHTTPRequestHandler):'
ANCHOR = '        self.answer(200, profile, "application/json" if split else "text/plain; charset=utf-8", headers)'


def stable_array(lines, stable):
    import json
    from urllib.parse import parse_qs, unquote, urlsplit
    docs = []
    matched = False
    for line in lines:
        url = urlsplit(line)
        title = unquote(url.fragment)
        if not title or title == stable['remarks']:
            raise ValueError('PROFILE_NAME')
        if url.scheme == 'amneziawg':
            docs.append(dict(type='amneziawg', version=1, servers=[dict(name=title, config=url.netloc)]))
            continue
        if not url.hostname or not url.username or url.password is not None:
            raise ValueError('PROFILE_ADDRESS')
        dest = dict(address=url.hostname, port=url.port or 443)
        user = unquote(url.username)
        if url.scheme == 'hysteria2':
            out = dict(stable['outbounds'][1], tag='proxy')
            if (out['protocol']!='hysteria' or dest != {k:out['settings'][k] for k in dest}
                    or user!=out['streamSettings']['hysteriaSettings']['auth']):
                raise ValueError('MEDIA_CHANGED')
        else:
            args = parse_qs(url.query, keep_blank_values=True)
            if any(len(v)!=1 for v in args.values()):
                raise ValueError('DUPLICATE_PARAMETER')
            q = {k:v[0] for k,v in args.items()}
            net = q.pop('type','tcp')
            net = {'splithttp':'xhttp','tcp':'raw'}.get(net,net)
            sec = q.pop('security')
            stream = dict(network=net, security=sec)
            if url.scheme=='vless':
                dest.update(id=user,encryption=q.pop('encryption','none'))
                if 'flow' in q:
                    dest['flow'] = q.pop('flow')
            elif url.scheme=='trojan':
                dest.update(password=user)
            else:
                raise ValueError('UNKNOWN_SCHEME')
            tls = dict(serverName=q.pop('sni',url.hostname))
            if 'fp' in q:
                tls['fingerprint'] = q.pop('fp')
            if 'alpn' in q:
                tls['alpn'] = q.pop('alpn').split(',')
            if sec=='reality':
                tls.update(publicKey=q.pop('pbk'), shortId=q.pop('sid',''), spiderX=q.pop('spx',''))
                stream['realitySettings'] = tls
            elif sec=='tls':
                stream['tlsSettings'] = tls
            else:
                raise ValueError('UNKNOWN_SECURITY')
            if net=='ws':
                stream['wsSettings'] = dict(path=q.pop('path','/'), host=q.pop('host',tls['serverName']))
                matched |= user == stable['outbounds'][0]['settings']['id']
            elif net=='xhttp':
                extra = json.loads(q.pop('extra','{}'))
                extra.update({k:q.pop(k) for k in ('path','host','mode') if k in q})
                stream['xhttpSettings'] = extra
            elif net=='grpc':
                stream['grpcSettings'] = dict(serviceName=q.pop('serviceName'), multiMode=q.pop('mode','gun')=='multi')
                if 'authority' in q:
                    stream['grpcSettings']['authority'] = q.pop('authority')
            elif net!='raw' or q.pop('headerType','none')!='none':
                raise ValueError('UNKNOWN_TRANSPORT')
            if q.pop('allowInsecure','0') not in ('0','false') or q:
                raise ValueError('UNSUPPORTED_PARAMETER')
            out = dict(tag='proxy',protocol=url.scheme,settings=dest,streamSettings=stream)
        docs.append(dict(remarks=title,inbounds=stable['inbounds'],outbounds=[out]))
    if not matched:
        raise ValueError('WS_OWNER')
    return docs+[stable]


def stable_existing(nick, token, body, settings, policy, uid, media):
    import hashlib
    import json
    if policy.get('blocked'):
        raise ValueError('BLOCKED')
    lines = [s for s in body.decode().splitlines() if s and not s.startswith('#')]
    stable = lastvn_stable(uid, settings, media)
    docs = stable_array(lines, stable)
    payload = json.dumps(docs, sort_keys=True, separators=(',',':')).encode()
    digest = hashlib.sha256(nick.encode()+b'\0'+token.encode()+b'\0'+payload).hexdigest()
    return digest, payload


HOOK = '''        if (CENTRAL_DE and not split and not location.query and
                self.headers.get("User-Agent","").lower().startswith("incy/")):
            try:
                raw = (PROFILES/token).read_bytes().strip()
                uid = direct_profile(raw).username
                digest, candidate = stable_existing(nick, token, profile, settings,
                    json.loads(POLICY.read_bytes())[nick], uid, stable_media(nick, token))
                if digest in STABLE_APPROVED:
                    profile = candidate
            except (OSError, ValueError, TypeError, KeyError, AttributeError, StopIteration, IndexError):
                pass
'''


def patch(src, approved):
    require(src.count(ANCHOR)==src.count(MARK)==1 and 'STABLE_APPROVED' not in src and
            'def stable_media(' in src and 'def lastvn_stable(' in src, 'EXPECTED_STABLE_PILOT')
    helpers = inspect.getsource(stable_array)+'\n'+inspect.getsource(stable_existing)
    helpers += '\nSTABLE_APPROVED = '+repr(sorted(approved))+'\n\n'
    helpers += f'''_stable_original_metadata = app_metadata


def app_metadata(*args, **kwargs):
    items = _stable_original_metadata(*args, **kwargs)
    return tuple((k,v) for k,v in items if k.lower() != 'profile-description') + (
        ('profile-description', {ENCODED!r}),)


'''
    answer = ANCHOR.replace('if split else','if split or profile.startswith(b"[") else')
    out = src.replace(MARK, helpers+MARK).replace(ANCHOR,HOOK+answer)
    out = out.replace('"Accept, Sec-Fetch-Mode"', '"Accept, Sec-Fetch-Mode, User-Agent"')
    compile(out, str(SUB), 'exec')
    return out


def fetch(token, incy=False, *, verify_description=False):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(6)
        s.connect('/run/lastvn-subscription/http.sock')
        ua = 'INCY/3.9.1/Windows' if incy else 'LastVN-check'
        s.sendall(f'GET /sub/{token} HTTP/1.0\r\nHost: lastvn.ru\r\nUser-Agent: {ua}\r\nAccept: */*\r\n\r\n'.encode())
        with http.client.HTTPResponse(s) as resp:
            resp.begin()
            require(resp.status==200, 'SUB_HTTP_'+str(resp.status))
            if verify_description:
                require(resp.getheader('profile-description')==ENCODED,'DESCRIPTION_MISSING')
            return resp.getheader('Content-Type'),resp.read()


def prepare():
    import base64
    from urllib.parse import urlsplit
    snap = Path('/run/lastvn-data/accounts.json')
    require(0<=time.time()-snap.stat().st_mtime<30,'STALE_ACCOUNTS')
    accounts = json.loads(snap.read_bytes())
    policy = json.loads(Path('/etc/lastos-limits.json').read_bytes())
    settings = json.loads(Path('/etc/lastos-transports.json').read_bytes())
    config = json.loads(Path('/usr/local/etc/xray/config.json').read_bytes())
    server = json.loads(Path('/run/lastvn-salamander/server.json').read_bytes())
    tokens = dict(line.split() for line in Path('/usr/local/etc/xray/lastvn.tokens').read_text().splitlines() if line.strip())
    deadlines = Path('/etc/lastvn-expiry.json')
    expiry = json.loads(deadlines.read_bytes()) if deadlines.exists() else {}
    checks = {}
    approved = set()
    for nick,token in tokens.items():
        key = hashlib.sha256(token.encode()).hexdigest()
        account = accounts.get(nick,{})
        if not account.get('active') or policy[nick].get('blocked') or expiry.get(key,sys.maxsize)<=time.time():
            continue
        require(account['token']==token and re.fullmatch('[a-f0-9]{32}',token),'ACCOUNT_CHANGED')
        raw = (Path('/var/www/lastvn/sub')/token).read_bytes().strip()
        uid = next(urlsplit(s).username for s in base64.b64decode(raw,validate=True).decode().splitlines() if s.startswith('vless://'))
        media = pilot['stable_media'](nick,token)
        pilot['validate_gaming'](server,media,nick,policy[nick])
        old = fetch(token)
        digest, payload = stable_existing(nick,token,old[1],settings,policy[nick],uid,media)
        docs = json.loads(payload)
        pilot['validate'](config,nick,docs[-1])
        for i,doc in enumerate(docs):
            if doc.get('type')=='amneziawg':
                continue
            result = subprocess.run(['/usr/local/bin/xray','run','-test','-c','stdin:'],
                input=json.dumps(doc).encode(),capture_output=True,timeout=10)
            require(result.returncode==0,'XRAY_REJECTED_POSITION_'+str(i+1))
        checks[token] = (old,payload)
        approved.add(digest)
    require(checks and len(checks)==len(approved),'NO_UNIQUE_ACCOUNTS')
    return approved, checks


lastvn_stable = pilot['lastvn_stable']


def ordinary(response):
    mime,body = response
    # Usage metadata can change between requests while a client is connected.
    return mime, [line for line in body.splitlines() if not line.startswith(b'#')]


def activate(before, after, checks):
    require(SUB.read_bytes()==before,'HANDLER_CHANGED')
    try:
        save(after)
        restart()
        for token,(old,payload) in checks.items():
            require(ordinary(fetch(token,verify_description=True))==ordinary(old),'LEGACY_CHANGED')
            require(fetch(token,True,verify_description=True)==('application/json',payload),'INCY_MISMATCH')
    except BaseException:
        if SUB.read_bytes()==after:
            save(before)
            restart()
            print('RESTORED_PILOT')
        raise


def deploy():
    require(os.getuid()==0 and Path('/etc/lastvn-central-de').is_file(), 'DE_ROOT_ONLY')
    require(not SUB.is_symlink() and SUB.stat().st_uid==0,'UNSAFE_HANDLER')
    os.umask(0o077)
    lock = open('/run/lock/lastos-admin.lock','a')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    before = SUB.read_bytes()
    if sys.argv[1:]==['rollback']:
        require(before==(ROOT/'after').read_bytes(),'HANDLER_CHANGED')
        save((ROOT/'before').read_bytes())
        restart()
        print('PILOT_RESTORED')
        return
    require(sys.argv[1:]==['apply'],'USE_APPLY_OR_ROLLBACK')
    original = (Path('/root/lastvn-stable-v1')/'after').read_bytes()
    require(before in [original,
                       (ROOT/'after').read_bytes() if (ROOT/'after').is_file() else None], 'PILOT_CHANGED')
    approved, checks = prepare()
    if ROOT.exists():
        require((ROOT/'before').read_bytes()==original, 'PILOT_BACKUP_CHANGED')
    after = patch(original.decode(),approved).encode()
    if not ROOT.exists():
        with tempfile.TemporaryDirectory(dir='/root') as tmp:
            folder = Path(tmp)/'snapshot'
            folder.mkdir()
            (folder/'before').write_bytes(original)
            for name in ('stable_existing.py','stable_prod.py','dns_prod.py'):
                (folder/name).write_bytes(Path(__file__).with_name(name).read_bytes())
            folder.rename(ROOT)
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        draft = Path(tmp)/'after'
        draft.write_bytes(after)
        activate(before,after,checks)
        draft.replace(ROOT/'after')
    print('STABLE_EXISTING_LOCAL_OK',len(checks))


if __name__=='__main__':
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        deploy()
    except (ValueError, KeyError) as err:
        code = str(err.args[0]) if err.args else ''
        raise SystemExit(code if re.fullmatch('[A-Z_]{3,48}',code) else 'STABLE_INVALID_INPUT')
    except RuntimeError as err:
        raise SystemExit(str(err))
    except BaseException as err:
        raise SystemExit('STABLE_FAILED '+type(err).__name__)
