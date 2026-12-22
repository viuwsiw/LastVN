"""Reversible DE WebSocket tuning and opt-in TLS profile comparison."""
import base64
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess as sp
import sys
import tempfile
import time

ROOT = Path('/etc/nginx/conf.d')
SITE = ROOT/'lastvn-ws.conf'
DIRECT = ROOT/'lastvn-direct-ws.conf'
SUB = Path('/usr/local/sbin/lastos-subscriptions')
BACK = Path('/root/lastvn-port-test')
HOST = '92-243-74-67.sslip.io'
WS = '        proxy_buffer_size 16k;\n        proxy_buffers 4 16k;\n'
MARK = '# LastVN TLS comparison v1'


def tune(text, port):
    anchor = f'        proxy_pass http://127.0.0.1:{port};\n'
    blocks = [m for m in re.finditer(r'(?m)^    location = [^\s{}]+ \{\n([^{}]+)^    \}',text)
              if anchor in m[1]]
    if len(blocks)!=1:
        raise ValueError('unknown WS location')
    m=blocks[0]
    if 'proxy_set_header Upgrade $http_upgrade;' not in m[1] or m[1].count(anchor)!=1:
        raise ValueError('unknown WS headers')
    if WS in m[1]:
        return text
    if re.search(r'(?m)^\s*(proxy_buffer_size|proxy_buffers|proxy_busy_buffers_size|include)\s',m[1]):
        raise ValueError('custom WS buffers')
    return text[:m.start(1)] + m[1].replace(anchor,anchor+WS) + text[m.end(1):]


def port_variants(data, settings):
    from urllib.parse import urlsplit, parse_qs, quote
    import base64
    lines=base64.b64decode(data,validate=True).decode().splitlines()
    extra=[]
    for line in lines:
        url=urlsplit(line)
        if url.scheme!='vless' or url.hostname!=settings['hostname'] or url.port!=19443:
            continue
        params=parse_qs(url.query)
        if params.get('security')!=['tls'] or params.get('sni')!=[settings['hostname']]:
            continue
        if params.get('type')==['ws'] and params.get('path')==[settings['path']]:
            label='WebSocket'
        elif params.get('type')==['grpc'] and params.get('serviceName')==[settings['grpc']]:
            label='gRPC'
        else:
            continue
        candidate=url._replace(netloc=url.netloc.rsplit(':',1)[0]+':443',
            fragment=quote('LastVN | 🇩🇪 '+label+' · 443',safe='')).geturl()
        if not any(item.partition('#')[0]==candidate.partition('#')[0] for item in lines+extra):
            extra.append(candidate)
    if not extra:
        return data
    return base64.b64encode('\n'.join(lines+extra).encode())


def patch_subscription(source, digest):
    import inspect
    if MARK in source:
        raise ValueError('already configured')
    hook=re.compile(r'(?m)^( +)profile = branded_profile\(profile, split, settings(?:, token)?\)$')
    match, = hook.finditer(source)
    if not re.fullmatch('[0-9a-f]{64}',digest) or source.count('def branded_profile(')!=1:
        raise ValueError('unknown subscription layout')
    indent=match[1]
    add = ('\n'+indent+'if not split and settings and _port_hash(token.encode()).hexdigest() == '+repr(digest)+':'
           +'\n'+indent+'    profile = port_variants(profile, settings)')
    out=source[:match.end()]+add+source[match.end():]
    helper=MARK+'\nfrom hashlib import sha256 as _port_hash\n'+inspect.getsource(port_variants)+'\n\n'
    out=out.replace('def branded_profile(',helper+'def branded_profile(')
    compile(out,'subscription','exec')
    return out


def profile(token):
    c=http.client.HTTPConnection('localhost')
    try:
        c.sock=socket.socket(socket.AF_UNIX)
        c.sock.settimeout(4)
        c.sock.connect('/run/lastvn-subscription/http.sock')
        c.request('GET','/sub/'+token+'?format=profile',headers={'Accept':'text/plain'})
        response=c.getresponse()
        if response.status!=200:
            raise ValueError('subscription unavailable')
        return response.read()
    finally:
        c.close()


def probe(settings, ports=(19443,443), ca=None):
    # Both listeners must complete verified TLS. Require a real upgrade
    # to the same Xray WS path without sending any user credentials.
    for port in ports:
        for proto in ('http/1.1','h2'):
            ctx=ssl.create_default_context(cafile=ca)
            ctx.set_alpn_protocols([proto])
            with socket.create_connection(('127.0.0.1',port),timeout=5) as raw:
                with ctx.wrap_socket(raw,server_hostname=HOST) as tls:
                    if proto=='h2':
                        if tls.selected_alpn_protocol()!='h2':
                            raise ValueError('h2 negotiation failed')
                        continue
                    key=base64.b64encode(os.urandom(16)).decode()
                    ws=settings['path']
                    if not re.fullmatch('/[a-zA-Z0-9_/-]+',ws):
                        raise ValueError('unexpected WS path')
                    tls.sendall((f'GET {ws} HTTP/1.1\r\nHost: {HOST}\r\nUpgrade: websocket\r\n'
                                 f'Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n'
                                 'Sec-WebSocket-Version: 13\r\n\r\n').encode())
                    with tls.makefile('rb') as r:
                        if not r.readline(512).startswith(b'HTTP/1.1 101 '):
                            raise ValueError('WS handshake failed on '+str(port))
        print('TLS H2 WS_OK',port)


def write(path,data):
    st=path.stat()
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        os.fchown(f.fileno(),st.st_uid,st.st_gid)
        os.fchmod(f.fileno(),stat.S_IMODE(st.st_mode))
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name,path)


def activate():
    sp.run(['nginx','-t','-q'],check=True)
    sp.run(['systemctl','reload','nginx'],check=True)
    sp.run(['systemctl','restart','lastvn-subscription'],check=True)
    for _ in range(50):
        if Path('/run/lastvn-subscription/http.sock').is_socket():
            return
        time.sleep(.1)
    raise RuntimeError('subscription socket unavailable')


def install(undo):
    if not Path('/etc/lastvn-central-de').is_file():
        raise ValueError('DE only')
    files=[SITE,SUB]
    if undo:
        if (BACK/(DIRECT.name+'.before')).exists():
            files.append(DIRECT)
    elif DIRECT.is_file() and 'proxy_pass http://127.0.0.1:19449;' in DIRECT.read_text():
        files.append(DIRECT)
    if any(p.is_symlink() or p.stat().st_uid for p in files):
        raise ValueError('unexpected file owner or link')
    old={p:p.read_bytes() for p in files}
    if undo:
        if any(old[p]!=(BACK/(p.name+'.after')).read_bytes() for p in files):
            raise ValueError('files changed since installation')
        new={p:(BACK/(p.name+'.before')).read_bytes() for p in files}
    else:
        if BACK.exists():
            raise ValueError('existing backup - check previous installation')
        settings=json.loads(Path('/etc/lastos-transports.json').read_text())
        if settings['hostname']!=HOST or settings['tls_port']!=19443:
            raise ValueError('unexpected TLS listener')
        check=sp.check_output(['nginx','-T','-q'])
        if any(b'# configuration file '+os.fsencode(p)+b':\n'+old[p] not in check for p in files if p!=SUB):
            raise ValueError('nginx site not loaded')
        probe(settings)
        name=input('LastOS login for 443 test profiles: ').strip()
        account=json.loads(Path('/run/lastvn-data/accounts.json').read_bytes()).get(name,{})
        token=account.get('token','')
        if not account.get('active') or not re.fullmatch('[a-f0-9]{32}',token):
            raise ValueError('active login required')
        raw=profile(token)
        expected=port_variants(raw,settings)
        if len(base64.b64decode(expected).splitlines())!=len(base64.b64decode(raw).splitlines())+2:
            raise ValueError('expected one WS and one gRPC link on 19443')
        new={p:tune(old[p].decode(),16201 if p==SITE else 19449).encode() for p in files if p!=SUB}
        new[SUB]=patch_subscription(old[SUB].decode(),hashlib.sha256(token.encode()).hexdigest()).encode()
        BACK.mkdir(mode=0o700)
        for p in files:
            (BACK/(p.name+'.before')).write_bytes(old[p])
            (BACK/(p.name+'.after')).write_bytes(new[p])
        (BACK/'port_update.py').write_bytes(Path(__file__).read_bytes())
    if any(p.read_bytes()!=old[p] for p in files):
        raise ValueError('concurrent configuration change')
    try:
        for p in files:
            write(p,new[p])
        activate()
        if not undo:
            probe(settings)
            if profile(token)!=expected:
                raise ValueError('variant verification failed')
    except BaseException:
        for p in files:
            write(p,old[p])
        activate()
        if not undo:
            BACK.rename(BACK.with_name('lastvn-port-test.failed-'+str(time.time_ns())))
        print('PREVIOUS_CONFIG_RESTORED')
        raise
    if undo:
        BACK.rename(BACK.with_name('lastvn-port-test.restored-'+str(time.time_ns())))
        print('PORT_ROLLBACK_OK')
    else:
        print('WS_BUFFER_OK',len(files)-1,'sites; WS_GRPC_443_OK')


if __name__=='__main__':
    if sys.argv[1:] not in (['apply'],['rollback']):
        sys.exit('apply | rollback')
    os.umask(0o077)
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        install(sys.argv[1]=='rollback')
