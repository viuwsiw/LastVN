"""DE only. Validate WSS upgrades with a synthetic header before publishing INCY ED."""
import base64
import http.client
import json
import os
from pathlib import Path
import re
import runpy
import signal
import ssl
import subprocess as sp
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import stable_refresh as stable
from stable_refresh import need
from ws_early import early_data
import profile_names

OLD = b'                if digest in STABLE_APPROVED:\n                    profile = candidate\n'
NEW = OLD.replace(b'= candidate', b'= ws_early_payload(candidate)')
MARK = b'class Handler(BaseHTTPRequestHandler):'


def patch(src, remove):
    block = Path(__file__).with_name('ws_early.py').read_bytes().replace(b'\r\n', b'\n') + b'\n\n'
    need(src.count(MARK) == 1, 'UNKNOWN_HANDLER')
    if NEW in src:
        need(src.count(NEW) == 1 and block+MARK in src, 'UNKNOWN_ED_VERSION')
        result = src.replace(block+MARK, MARK).replace(NEW, OLD) if remove else src
    else:
        need(src.count(OLD) == 1 and b'ws_early_payload' not in src, 'EXPECTED_STABLE_HANDLER')
        result = src if remove else src.replace(MARK, block+MARK).replace(OLD, NEW)
    compile(result, 'subscription', 'exec')
    return result


def probe(endpoint):
    host, port, path = endpoint
    need(re.fullmatch(r'[A-Za-z0-9.-]+',host) and re.fullmatch(r'/[A-Za-z0-9_./-]*',path),
         'UNEXPECTED_ENDPOINT')
    marker = base64.urlsafe_b64encode(os.urandom(12)).decode()
    context = ssl.create_default_context()
    context.set_alpn_protocols(['http/1.1'])
    conn = http.client.HTTPSConnection(host, port, timeout=7, context=context)
    # Test the local TLS frontend with real SNI, never send a client UUID.
    import socket
    conn._create_connection = lambda addr, *args, **kw: socket.create_connection(('127.0.0.1',port),7)
    try:
        conn.request('GET',path,headers={'Host':host,'Connection':'Upgrade','Upgrade':'websocket',
            'Sec-WebSocket-Version':'13','Sec-WebSocket-Key':base64.b64encode(os.urandom(16)).decode(),
            'Sec-WebSocket-Protocol':marker})
        with conn.getresponse() as resp:
            need(resp.status == 101 and resp.getheader('Sec-WebSocket-Protocol') == marker,
                 'WS_HEADER_FAILED_'+str(port))
    finally:
        conn.close()
    print('WSS_HEADER_OK',port)


def preflight(checks):
    cfg = sp.run(['nginx','-T'],capture_output=True,timeout=15,check=True).stdout.lower()
    need(not any(key in cfg for key in (b'$http_sec_websocket_protocol',
         b'$sent_http_sec_websocket_protocol', b'$upstream_http_sec_websocket_protocol'))
         and not re.search(rb'error_log[^;]*\bdebug\b',cfg), 'REVIEW_NGINX_HEADER_LOGGING')
    endpoints = set()
    for _, payload in checks.values():
        docs = json.loads(payload)
        need(docs[-1].get('remarks') == '🇩🇪 LastVN | Stable', 'MISSING_STABLE')
        for old,new in zip(docs,early_data(docs)):
            if new == old:
                continue
            out = old['outbounds'][0]
            stream = out['streamSettings']
            ws = stream['wsSettings']
            host = stream['tlsSettings']['serverName']
            need(host == ws.get('host',host), 'CUSTOM_WS_HOST')
            endpoint = host, out['settings']['port'], ws['path']
            if endpoint not in endpoints:
                result = sp.run(['/usr/local/bin/xray','run','-test','-c','stdin:'],
                    input=json.dumps(new).encode(),capture_output=True,timeout=10)
                need(result.returncode == 0,'XRAY_REJECTED_ED')
                endpoints.add(endpoint)
    ports = {e[1] for e in endpoints}
    need(19450 in ports and ports.intersection({443,19443}), 'CHECK_WS1_WS2_PROFILES')
    for endpoint in sorted(endpoints):
        probe(endpoint)


def deploy(action, api, root):
    sub = api['SUB']
    before = sub.read_bytes()
    after = patch(before,action == 'rollback')
    if action != 'rollback':
        approved, checks = api['prepare']()
        need(checks and len(checks)==len(approved),'NO_VERIFIED_ACCOUNTS')
        need(stable.update(before,approved)==before, 'RUN_STABLE_REFRESH_FIRST')
        stable.verify(api,checks)
        preflight(checks)
        print('VERIFIED_ACCOUNTS',len(checks))
    if after == before:
        print('ED_OFF' if action == 'rollback' else 'ED_ACTIVE')
        return
    if action == 'check':
        print('ED_READY')
        return
    folder = Path(tempfile.mkdtemp(prefix='ws-ed-',dir=root))
    (folder/'before').write_bytes(before)
    print('BACKUP',folder,flush=True)
    profile_names.write(before,after)
    try:
        profile_names.restart()
        need(sub.read_bytes()==after,'HANDLER_CHANGED')
        if action == 'apply':
            stable.verify(api,checks)
    except BaseException:
        profile_names.write(after,before)
        profile_names.restart()
        print('PREVIOUS_HANDLER_RESTORED')
        raise
    print('ED_OFF' if action == 'rollback' else 'ED_ACTIVE')


def main():
    import fcntl
    need(os.getuid()==0 and Path('/etc/lastvn-central-de').is_file(),'DE_ROOT_ONLY')
    need(len(sys.argv)==2 and sys.argv[1] in ('check','apply','rollback'),'USE_CHECK_APPLY_ROLLBACK')
    os.umask(0o077)
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
        sub = profile_names.SUB
        need(not sub.is_symlink() and sub.stat().st_uid==0 and not sub.stat().st_mode & 0o022,
             'UNSAFE_HANDLER')
        api = {'SUB':sub}
        if sys.argv[1] != 'rollback':
            for name in ('stable_existing.py','stable_prod.py','dns_prod.py'):
                p = stable.ROOT/name
                need(p.is_file() and not p.is_symlink() and p.stat().st_uid==0
                     and not p.stat().st_mode & 0o022,'CHECK_STABLE_INSTALLATION')
            api = runpy.run_path(str(stable.ROOT/'stable_existing.py'))
            need(api['SUB']==sub,'UNKNOWN_SUBSCRIPTION_PATH')
        deploy(sys.argv[1],api,Path('/root'))


if __name__ == '__main__':
    signal.signal(signal.SIGHUP,signal.SIG_IGN)
    signal.signal(signal.SIGTERM,signal.default_int_handler)
    try:
        main()
    except Exception as exc:
        code = str(exc)
        sys.exit(code if re.fullmatch('[A-Z0-9_]{3,64}',code) else 'WS_ED_FAILED '+type(exc).__name__)
