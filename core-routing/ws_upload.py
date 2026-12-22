"""Opt-in DE direct WS change for LastVN's 128 KiB Linux notsent threshold."""
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

ROOT = Path('/etc/lastvn-direct-ws')
CONFIG = ROOT / 'config.json'
BACKUP = ROOT / 'before-upload.bak'
UNIT = 'lastvn-direct-ws.service'
# Linux IPPROTO_TCP / TCP_NOTSENT_LOWAT. A write readiness threshold,
# not a bandwidth limit. Allow a larger burst without changing host sysctls.
STREAM = {'sockopt': {'customSockopt': [
    dict(system='linux', network='tcp', level='6', opt='25', type='int', value='524288')
]}}


def change(cfg, rollback=False):
    inbound, = cfg['inbounds']
    if (inbound['port'] != 19449 or inbound['listen'] != '127.0.0.1' or
            inbound['streamSettings']['network'] != 'ws'):
        raise ValueError('unexpected WS backend')
    direct, = [o for o in cfg['outbounds'] if o.get('tag') == 'direct' and o['protocol'] == 'freedom']
    if direct.get('streamSettings') == STREAM:
        if not rollback:
            return False
        del direct['streamSettings']
    elif 'streamSettings' in direct or rollback:
        raise ValueError('unexpected outbound configuration')
    else:
        direct['streamSettings'] = STREAM
    return True


def replace(data):
    with tempfile.NamedTemporaryFile(dir=ROOT, delete=False) as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, CONFIG)


def restart():
    subprocess.run(['systemctl', 'restart', UNIT], check=True)
    time.sleep(2)
    subprocess.run(['systemctl', 'is-active', '--quiet', UNIT], check=True)


def deploy(rollback):
    if (ROOT/'role').read_text().strip() != 'de' or CONFIG.is_symlink():
        raise SystemExit('DE_DIRECT_WS_ONLY')
    original = CONFIG.read_bytes()
    cfg = json.loads(original)
    if not change(cfg, rollback):
        print('ALREADY_APPLIED')
        return
    if rollback:
        if not BACKUP.is_file():
            raise SystemExit('NO_BACKUP')
    else:
        if Path('/proc/sys/net/ipv4/tcp_notsent_lowat').read_text().strip() != '131072':
            raise SystemExit('SKIP_DIFFERENT_HOST_THRESHOLD')
        if BACKUP.exists():
            raise SystemExit('BACKUP_EXISTS')
        with BACKUP.open('xb') as f:
            f.write(original)
    # Rollback removes just our option, preserving later account syncs.
    try:
        replace(json.dumps(cfg, indent=2).encode())
        restart()
    except BaseException:
        replace(original)
        restart()
        if not rollback:
            BACKUP.unlink()
        raise
    if rollback:
        BACKUP.unlink()
    print('WS_ROLLBACK_OK' if rollback else 'WS_APPLIED')


if __name__ == '__main__':
    if os.geteuid() or sys.argv[1:] not in (['apply'], ['rollback']):
        raise SystemExit('root: ws_upload.py apply|rollback')
    os.umask(0o077)
    with open('/run/lastvn-direct-ws.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        deploy(sys.argv[1] == 'rollback')
