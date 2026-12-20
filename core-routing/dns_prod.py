"""Install a second INCY subscription format on DE without changing the existing feed."""
import base64
import fcntl
import http.client
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess as sp
import sys
import tempfile
import time
from urllib.parse import urlsplit

SUB = Path('/usr/local/sbin/lastos-subscriptions')
ROOT = Path('/root/lastvn-doh-v1')
SOCK = '/run/lastvn-subscription/http.sock'
BUTTON = '<button type="button" data-format="">Скопировать подписку</button>'
EXTRA = '<button type="button" data-format="doh">Скопировать WS DoH</button>'
ANCHOR = '        if location.query == "format=hysteria":'
HOOK = '''        if "doh" in formats:
            if not CENTRAL_DE or split or formats != ["doh"]:
                self.answer(404, b"Not found", "text/plain")
                return
            try:
                policy = json.loads(POLICY.read_bytes()).get(nick, {})
                if policy.get("blocked"):
                    self.answer(403, b"Unavailable", "text/plain")
                    return
                document = lastvn_doh(direct_profile(profile.strip()).username, settings)
                info = app_metadata(nick, used, quota, rate, uploaded=uploaded)
                title = "base64:" + base64.b64encode(("LastVN DoH | "+nick).encode()).decode()
                headers = tuple((k, title if k == "profile-title" else v) for k,v in info)
            except (OSError, ValueError, TypeError, KeyError, AttributeError, StopIteration):
                self.answer(503, b"Profile unavailable", "text/plain")
                return
            self.answer(200, json.dumps(document).encode(), "application/json", headers)
            return
'''
HELPER = '''def lastvn_doh(uid, settings):
    from uuid import UUID
    import re
    host, port, path = settings['hostname'], int(settings['tls_port']), settings['path']
    if not (re.fullmatch(r'[A-Za-z0-9.-]+', host) and path.startswith('/') and 0 < port < 65536):
        raise ValueError('INVALID_WS')
    return {
        'remarks': 'LastVN DE | WS DoH',
        'dns': {'servers': ['https://9.9.9.9/dns-query', 'https://1.1.1.1/dns-query'],
                'enableParallelQuery': False, 'disableFallback': False, 'tag': 'resolver'},
        'inbounds': [dict(protocol='socks', listen='127.0.0.1', port=10808, settings=dict(udp=True))],
        'outbounds': [
            dict(tag='proxy', protocol='vless',
                 settings=dict(vnext=[dict(address='92.243.74.67', port=port, users=[
                     dict(id=str(UUID(uid)), encryption='none')])]),
                 streamSettings=dict(network='ws', security='tls',
                                     tlsSettings=dict(serverName=host, alpn=['http/1.1']),
                                     wsSettings=dict(host=host, path=path))),
            dict(tag='dns-out', protocol='dns', settings=dict(nonIPQuery='reject'))],
        'routing': {'domainStrategy': 'AsIs', 'rules': [
            dict(type='field', inboundTag=['resolver'], outboundTag='proxy'),
            dict(type='field', network='tcp,udp', port=53, outboundTag='dns-out')
        ]}
    }


'''


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def patch(src):
    marker = 'class Handler(BaseHTTPRequestHandler):'
    require(src.count(marker)==src.count(ANCHOR)==1 and BUTTON in src and
            'def lastvn_doh(' not in src and 'formats = parse_qs(location.query' in src and
            src.index('nick = account_for(token)') < src.index(ANCHOR), 'UNKNOWN_HANDLER')
    out = src.replace(marker, HELPER+marker).replace(ANCHOR, HOOK+ANCHOR)
    answer = '    def answer(self, status, body, content_type, headers=()):\n'
    require(out.count(answer)==1, 'UNKNOWN_ANSWER')
    out = out.replace(answer, answer + f"""        if CENTRAL_DE and status == 200 and content_type.startswith("text/html"):
            body = body.replace({BUTTON!r}.encode(), {(BUTTON+EXTRA)!r}.encode(), 1)
""")
    compile(out, str(SUB), 'exec')
    return out


def save(data):
    st = SUB.stat()
    with tempfile.TemporaryDirectory(dir=SUB.parent) as tmp:
        draft = Path(tmp)/'handler'
        draft.write_bytes(data)
        os.chown(draft, st.st_uid, st.st_gid)
        draft.chmod(st.st_mode & 0o777)
        os.replace(draft, SUB)


def request(token, suffix='', html=False):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(4)
        s.connect(SOCK)
        accept = 'text/html' if html else 'text/plain'
        s.sendall(f'GET /sub/{token}{suffix} HTTP/1.0\r\nHost: lastvn.ru\r\nAccept: {accept}\r\n\r\n'.encode())
        with http.client.HTTPResponse(s) as resp:
            resp.begin()
            require(resp.status == 200, 'HTTP_'+str(resp.status))
            return resp.read()


def restart():
    sp.run(['systemctl','restart','lastvn-subscription.service'], check=True, timeout=40)
    for _ in range(50):
        try:
            with socket.socket(socket.AF_UNIX) as s:
                s.settimeout(.5)
                s.connect(SOCK)
                return
        except OSError:
            time.sleep(.2)
    raise RuntimeError('SOCKET_DOWN')


def verify(token, old, expected):
    require(request(token) == old, 'NORMAL_FEED_CHANGED')
    require(EXTRA.encode() in request(token, html=True), 'BUTTON_MISSING')
    require(json.loads(request(token,'?format=doh')) == expected, 'PROFILE_CHANGED')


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
        print('DOH_ROLLED_BACK')
        return
    require(sys.argv[1:] == ['apply'], 'USE_APPLY_OR_ROLLBACK')
    after = patch(before.decode()).encode()
    token, = [line.split()[1] for line in Path('/usr/local/etc/xray/lastvn.tokens').read_text().splitlines()
              if line.split()[:1]==['mama_test']]
    require(re.fullmatch('[a-f0-9]{32}',token), 'TOKEN_INVALID')
    old = request(token)
    require(b'vless://' in old, 'BASELINE_UNAVAILABLE')
    raw = (Path('/var/www/lastvn/sub')/token).read_bytes().strip()
    uid = next(urlsplit(s).username for s in base64.b64decode(raw,validate=True).decode().splitlines()
               if s.startswith('vless://'))
    scope = {}
    exec(HELPER,scope)
    expected = scope['lastvn_doh'](uid,json.loads(Path('/etc/lastos-transports.json').read_bytes()))
    with tempfile.TemporaryDirectory(dir=ROOT.parent) as tmp:
        config = Path(tmp)/'profile.json'
        config.write_text(json.dumps(expected))
        sp.run(['/usr/local/bin/xray','run','-test','-c',str(config)],timeout=10,check=True,capture_output=True)
    ROOT.mkdir(exist_ok=True,mode=0o700)
    require(not ROOT.is_symlink() and ROOT.stat().st_uid==0 and not ROOT.stat().st_mode & 0o077,'UNSAFE_BACKUP')
    for name,data in [('before',before),('after',after),('manage.py',Path(__file__).read_bytes())]:
        target = ROOT/name
        if target.exists():
            require(target.read_bytes()==data, 'BACKUP_EXISTS')
        else:
            target.write_bytes(data)
    require(SUB.read_bytes()==before, 'HANDLER_CHANGED')
    try:
        save(after)
        restart()
        verify(token,old,expected)
    except BaseException:
        if SUB.read_bytes()==after:
            save(before)
            restart()
            require(request(token), 'ROLLBACK_CHECK_FAILED')
            print('DOH_ROLLED_BACK')
        raise
    print('DOH_PROD_OK')


if __name__ == '__main__':
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        deploy()
    except RuntimeError as err:
        raise SystemExit(str(err))
    except BaseException as err:
        raise SystemExit('DOH_FAILED '+type(err).__name__)
