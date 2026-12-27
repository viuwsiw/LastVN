"""LastVN DE-only WSS recovery and existing Happy Eyeballs delay upgrade."""
import contextlib
import fcntl
import hashlib
import inspect
import json
import os
from pathlib import Path
import signal
import socket
import stat
import subprocess as sp
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import de_dual
from yt_ads import GW, WS, WS_UNIT, active, need, replace, validate

BRIDGE = Path('/usr/local/sbin/lastvn-ru6-ws')
BACK = Path('/root/lastvn-link-v1')
UNITS = {BRIDGE: 'lastvn-ru6-ws', GW: 'lastos-limits', WS: WS_UNIT, de_dual.MAIN: 'xray'}


async def reconnect(once, *, initial=0.25, maximum=5.0, healthy=15):
    import asyncio
    import random
    from aiohttp import ClientError, ClientSSLError

    loop = asyncio.get_running_loop()
    backoff = initial
    while True:
        started = loop.time()
        try:
            await once()
        except ClientSSLError:
            raise
        except (OSError, ClientError, asyncio.TimeoutError):
            pass
        if loop.time() - started >= healthy:
            backoff = initial
        await asyncio.sleep(random.uniform(0.8, 1.0) * backoff)
        backoff = min(maximum, backoff * 2)


def bridge(data):
    base = (HERE / 'ru6-ws.py').read_text()
    new = base
    for anchor, body in [
        ('from aiohttp import ClientSession,', 'from aiohttp import ClientTimeout, ClientSession,'),
        ('ClientSession(connector=connector)',
         'ClientSession(connector=connector, timeout=ClientTimeout(total=10, sock_connect=5))'),
        ('async def client():', inspect.getsource(reconnect) + '\n\nasync def client():'),
        ('asyncio.run(client())', 'asyncio.run(reconnect(client))'),
    ]:
        need(new.count(anchor) == 1, 'BRIDGE_TEMPLATE_CHANGED')
        new = new.replace(anchor, body)
    current = data.decode().replace('\r\n', '\n')
    need(current in (base, new), 'CUSTOM_BRIDGE_PRESERVED')
    # Import and compile the actual generated standalone file without starting either role.
    exec(compile(new, str(BRIDGE), 'exec'), {'__name__': 'preflight'})
    return data if current == new else new.encode()


def race(data):
    cfg = json.loads(data)
    paths = [o for o in cfg['outbounds'] if o.get('tag') == 'direct']
    if len(paths) != 1:
        return data
    direct, = paths
    sock = direct.get('streamSettings', {}).get('sockopt', {})
    if (direct.get('protocol') != 'freedom' or direct.get('sendThrough')
            or direct.get('proxySettings') or sock.get('dialerProxy') or sock.get('interface')
            or sock.get('domainStrategy') != 'ForceIP'
            or sock.get('happyEyeballs') not in [dict(de_dual.RACE, tryDelayMs=ms) for ms in (100, 200)]):
        return data
    sock['happyEyeballs']['tryDelayMs'] = 75
    return (json.dumps(cfg, indent=2, ensure_ascii=False) + '\n').encode()


def healthy(path):
    if path == BRIDGE:
        if not active(UNITS[path]):
            return False
        try:
            with socket.create_connection(('fd42:4c56:72::1', 11086), timeout=2) as s:
                s.sendall(b'\x05\x01\x00')
                return s.recv(2, socket.MSG_WAITALL) == b'\x05\x00'
        except OSError:
            return False
    if path == WS:
        return active(WS_UNIT) and bool(sp.check_output(
            ['ss', '-Hlt', 'sport = :19449'], timeout=5).strip())
    return de_dual.ready(path)


def reload_unit(path):
    sp.run(['systemctl', 'restart', UNITS[path]], check=True, timeout=90)
    end = time.monotonic() + 30
    while time.monotonic() < end:
        time.sleep(0.5)
        if healthy(path):
            time.sleep(1)
            if healthy(path):
                return
    raise RuntimeError('NOT_READY ' + UNITS[path])


def safe_read(path):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o6022,
         'UNSAFE_FILE ' + str(path))
    return path.read_bytes()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def backup(changes):
    folder = Path(tempfile.mkdtemp(dir=BACK.parent, prefix='lastvn-link-stage-'))
    meta = {}
    for path, (old, new) in changes.items():
        name = UNITS[path]
        (folder / name).write_bytes(old)
        meta[name] = [digest(old), digest(new)]
    (folder / 'manifest').write_text(json.dumps(meta))
    folder.rename(BACK)


def restore_plan():
    info = BACK.lstat()
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o077,
         'UNSAFE_BACKUP')
    meta = json.loads(safe_read(BACK / 'manifest'))
    need(meta and set(meta) <= set(UNITS.values()), 'UNKNOWN_BACKUP')
    changes = {}
    for path, name in reversed(UNITS.items()):
        if name not in meta:
            continue
        old, current = safe_read(BACK / name), safe_read(path)
        original, applied = meta[name]
        need(digest(old) == original and digest(current) in (original, applied),
             'LATER_CHANGE_PRESERVED ' + name)
        if old != current:
            if path != BRIDGE:
                validate(old)
            changes[path] = current, old
    return changes


def write(path, before, after):
    need(safe_read(path) == before, 'CONCURRENT_EDIT ' + UNITS[path])
    replace(path, after, path.stat())


def commit(changes):
    changed = []
    try:
        for path, (old, new) in changes.items():
            write(path, old, new)
            changed.append(path)
            reload_unit(path)
            print('HEALTHY', UNITS[path], flush=True)
        need(healthy(BRIDGE), 'CHECK_RU_SOCKS')
    except BaseException:
        for path in reversed(changed):
            old, new = changes[path]
            try:
                write(path, new, old)
                reload_unit(path)
                print('RESTORED', UNITS[path])
            except Exception:
                print('RESTORE_FAILED', UNITS[path], 'BACKUP', BACK, file=sys.stderr)
        raise


def deploy(action):
    if action == 'rollback':
        if not BACK.exists():
            print('NO_LINK_BACKUP')
            return
        changes = restore_plan()
        if changes:
            commit(changes)
        BACK.rename(BACK.with_name(BACK.name + '-restored-' + str(time.time_ns())))
        print('LINK_ROLLED_BACK')
        return
    need(active('wg-quick@lv-ru6') and healthy(BRIDGE), 'CHECK_WG_OR_RU_SOCKS')
    cmd = sp.check_output(['systemctl', 'show', '-p', 'ExecStart', '--value', UNITS[BRIDGE]],
                          timeout=5, text=True)
    need('/usr/bin/python3 ' + str(BRIDGE) + ' de ' in cmd, 'CHECK_DE_WSS_UNIT')
    changes = {}
    for path, name in UNITS.items():
        if path == WS and not active(name):
            print(name, 'INACTIVE_SKIPPED')
            continue
        if path == WS:
            need(WS.with_name('role').read_text().strip() == 'de', 'CHECK_WS_ROLE')
        old = safe_read(path)
        new = bridge(old) if path == BRIDGE else race(old)
        if old == new:
            print(name, 'UNCHANGED')
            continue
        if path != BRIDGE:
            need(healthy(path), 'UNHEALTHY ' + name)
            validate(old)
            validate(new)
        changes[path] = old, new
        print(name, 'FAST_RECONNECT' if path == BRIDGE else 'RACE_75MS')
    if not changes:
        print('LINK_UNCHANGED')
        return
    need(not BACK.exists() and not BACK.is_symlink(), 'CHECK_PREVIOUS_BACKUP ' + str(BACK))
    if action == 'check':
        print('LINK_READY')
        return
    backup(changes)
    commit(changes)
    print('LINK_APPLIED', BACK)


def main():
    need(os.geteuid() == 0 and Path('/etc/lastvn-central-de').is_file(), 'DE_ROOT_ONLY')
    need(len(sys.argv) == 2 and sys.argv[1] in ('check', 'apply', 'rollback'),
         'USE_CHECK_APPLY_ROLLBACK')
    os.umask(0o077)
    with contextlib.ExitStack() as stack:
        for file in ('/run/lock/lastos-admin.lock', '/run/lastvn-direct-ws.lock',
                     '/run/lastvn-link-pace.lock'):
            lock = stack.enter_context(open(file, 'a'))
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        deploy(sys.argv[1])


if __name__ == '__main__':
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        main()
    except RuntimeError as err:
        sys.exit(str(err))
