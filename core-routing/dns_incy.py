"""Export a private, standalone INCY profile. Never modify production services."""
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
from urllib.parse import urlsplit
from uuid import UUID

USER = 'mama_test'
EDGE = '92.243.74.67'
FILE = Path('/root/lastvn-mama-doh.json')


def check(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def profile(uid, settings):
    host, port, path = settings['hostname'], int(settings['tls_port']), settings['path']
    check(re.fullmatch(r'[A-Za-z0-9.-]+', host) and path.startswith('/') and 0 < port < 65536,
          'INVALID_WS')
    return {
        'remarks': 'LastVN DE | WS DoH',
        'dns': {'servers': ['https://9.9.9.9/dns-query', 'https://1.1.1.1/dns-query'],
                'enableParallelQuery': False, 'disableFallback': False, 'tag': 'resolver'},
        'inbounds': [dict(protocol='socks', listen='127.0.0.1', port=10808, settings=dict(udp=True))],
        'outbounds': [
            dict(tag='proxy', protocol='vless',
                 settings=dict(vnext=[dict(address=EDGE, port=port, users=[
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


def read(path):
    return json.loads(Path(path).read_bytes())


def current():
    check(os.getuid() == 0 and Path('/etc/lastvn-central-de').is_file(), 'DE_ROOT_ONLY')
    snap = Path('/run/lastvn-data/accounts.json')
    account = read(snap)[USER]
    token = account['token']
    check(0 <= time.time()-snap.stat().st_mtime < 30 and account['active'] is True
          and re.fullmatch('[a-f0-9]{32}', token) and not read('/etc/lastos-limits.json')[USER].get('blocked'),
          'ACCOUNT_NOT_READY')
    entries = Path('/usr/local/etc/xray/lastvn.tokens').read_text().splitlines()
    check([USER, token] in [line.split() for line in entries], 'TOKEN_CHANGED')
    data = (Path('/var/www/lastvn/sub')/token).read_bytes().strip()
    uid = next(urlsplit(s).username for s in base64.b64decode(data, validate=True).decode().splitlines()
               if s.startswith('vless://'))
    ws, = [i for i in read('/usr/local/etc/xray/config.json')['inbounds'] if i.get('tag') == 'lastvn-tls-ws']
    check(any(c.get('id') == uid and c.get('email') == USER for c in ws['settings']['clients']),
          'WS_OWNER_MISMATCH')
    return profile(uid, read('/etc/lastos-transports.json'))


def export():
    os.umask(0o077)
    payload = json.dumps(current(), separators=(',', ':')).encode()
    with tempfile.TemporaryDirectory(dir='/root') as tmp:
        draft = Path(tmp)/'profile.json'
        draft.write_bytes(payload)
        result = subprocess.run(['/usr/local/bin/xray','run','-test','-c',str(draft)],
                                capture_output=True, timeout=10)
        check(result.returncode == 0, 'XRAY_CONFIG_REJECTED')
        os.replace(draft, FILE)
    print('INCY_PROFILE_READY', FILE)
    try:
        import qrcode
    except ImportError:
        print('QR_UNAVAILABLE')
        return
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_L, border=4)
    qr.add_data(payload)
    qr.make(fit=True)
    import shutil
    columns, rows = shutil.get_terminal_size((160, 64))
    size = qr.modules_count + 8
    if columns < size or rows < (size+1)//2 + 3:
        print("QR_SCREEN_TOO_SMALL_USE_JSON")
        return
    qr.print_ascii(invert=True)


if __name__ == '__main__':
    try:
        export()
    except RuntimeError as err:
        raise SystemExit(str(err))
    except Exception as err:
        raise SystemExit('EXPORT_FAILED ' + type(err).__name__)
