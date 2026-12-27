"""LastVN N profile. Local root arms RU, DE drives a measured WG-only trial."""
import asyncio as a
import contextlib
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import subprocess as sp
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import wss_mtu as mtu
import wss_probe as probe
import wss_profile as profile
from link_pace import DE, RU, bind, need, run

STATE = Path('/root/lastvn-wss-v1')
PORT, CONTROL = 11089, 981
UNIT = 'lastvn-wss-trial.service'
DEADLINE = 360
HELLO = b'LastVN-WSS-N/1\n'
socks = mtu.socks


def role(de):
    return 'de' if de else 'ru'


def check_link(de):
    mtu.inspect_link(de)
    need(mtu.mtu() == mtu.NEW, 'EXPECTED_MTU_16384')


def sync_dir(folder):
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(path, body):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            out.write(body)
            out.flush()
            os.fsync(out.fileno())
            out.close()
            os.replace(tmp, path)
            sync_dir(path.parent)
        finally:
            tmp.unlink(missing_ok=True)


@contextlib.contextmanager
def locked():
    STATE.mkdir(mode=0o700, exist_ok=True)
    metadata = STATE.lstat()
    need(stat.S_ISDIR(metadata.st_mode) and not metadata.st_mode & 0o077
         and metadata.st_uid == 0, 'CHECK_STATE_PERMISSIONS')
    with (STATE/'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def load(de):
    path = STATE/'state.json'
    if not path.exists():
        return None
    item = json.loads(mtu.private(path))
    need(item['plan']['de'] == de and re.fullmatch('[a-f0-9]{16}', item['token']),
         'INVALID_BACKUP')
    return item


def write(item, status):
    item['status'] = status
    atomic(STATE/'state.json', json.dumps(item).encode())


def unit_path(token):
    need(re.fullmatch('[a-f0-9]{16}', token), 'BAD_TRANSACTION')
    return Path('/etc/systemd/system') / f'lastvn-wss-undo-{token}.service'


def snapshot(token):
    # The rescue service must still work after an interrupted checkout.
    root = HERE.parent
    dest = STATE/token
    files = {Path(__file__).resolve(), HERE/'ru6-ws.py'}
    for module in list(sys.modules.values()):
        src = getattr(module, '__file__', None)
        if src and src.endswith('.py') and Path(src).resolve().is_relative_to(root):
            files.add(Path(src).resolve())
    for path in files:
        target = dest/path.relative_to(root)
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        atomic(target, path.read_bytes())
    sync_dir(dest)
    sync_dir(STATE)
    return dest/Path(__file__).resolve().relative_to(root)


def arm(de, token):
    path = unit_path(token)
    script = snapshot(token)
    need(re.fullmatch(r'[/a-zA-Z0-9_.-]+', str(script)), 'UNSAFE_GUARD_PATH')
    body = f"""[Unit]
Description=LastVN restore unconfirmed WSS trial
After=network.target systemd-sysctl.service nginx.service lastvn-ru6-ws.service
StartLimitIntervalSec=600
StartLimitBurst=5
[Service]
Type=exec
ExecStart=/usr/bin/python3 -IB {script} {role(de)} guard {token}
Restart=on-failure
RestartSec=15s
UMask=0077
[Install]
WantedBy=multi-user.target
"""
    with path.open('xb') as f:
        os.fchmod(f.fileno(), 0o644)
        f.write(body.encode())
        f.flush()
        os.fsync(f.fileno())
    run('systemctl', 'daemon-reload')
    run('systemctl', 'enable', '--now', path.name)
    need(run('systemctl', 'is-active', path.name) == 'active', 'NO_WSS_GUARD')


def disarm(de, token):
    path = unit_path(token)
    if not path.exists():
        return
    try:
        # A guard that performed the recovery must not stop itself.
        if run('systemctl', 'show', '-p', 'MainPID', '--value', path.name) != str(os.getpid()):
            run('systemctl', 'stop', path.name)
        run('systemctl', 'disable', path.name)
        path.unlink()
        run('systemctl', 'daemon-reload')
    except (OSError, sp.SubprocessError):
        print('CHECK_GUARD_CLEANUP', path.name, flush=True)


def clock():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def boot():
    return Path('/proc/sys/kernel/random/boot_id').read_text().strip()


def restore(de, token=None):
    with locked():
        item = load(de)
        if not item or (token and item['token'] != token):
            return
        if item['status'] in ('pending', 'active'):
            # On a failed manual rollback the retained snapshot is reusable.
            profile.restore(item['plan'])
        write(item, 'restored')
    disarm(de, item['token'])
    print('WSS_RESTORED', role(de), flush=True)


def guard(de, token):
    with locked():
        item = load(de)
        if not item or item['token'] != token:
            return
    if item['boot'] == boot():
        time.sleep(max(0, item['until'] - clock()))
    with locked():
        item = load(de)
        if not item or item['token'] != token or item['status'] not in ('armed', 'pending'):
            return
        if item['status'] == 'pending':
            profile.restore(item['plan'])
        write(item, 'restored')
    print('WSS_WATCHDOG_RESTORED', role(de), flush=True)
    disarm(de, token)


def begin(de, plan, token):
    with locked():
        old = load(de)
        need(not old or old['status'] == 'restored', 'WSS_NOT_IDLE')
        item = dict(token=token, plan=plan, until=clock()+DEADLINE, boot=boot())
        write(item, 'armed')
    arm(de, token)


def advance(de, token, commit=False):
    with locked():
        item = load(de)
        need(item and item['token'] == token and item['boot'] == boot()
             and item['status'] == ('pending' if commit else 'armed')
             and clock() < item['until'] - 15, 'TRIAL_EXPIRED')
        if commit:
            write(item, 'active')
        else:
            write(item, 'pending')
            profile.apply(item['plan'])


@contextlib.contextmanager
def transaction(de, plan):
    token = secrets.token_hex(8)
    try:
        begin(de, plan, token)
        yield token
        with locked():
            item = load(de)
            need(item['token'] == token and item['status'] == 'active', 'UNCONFIRMED_WSS')
    except BaseException:
        restore(de, token)
        raise
    else:
        disarm(de, token)


async def healthy(de, plan):
    last = 'WG_OR_SOCKS_UNAVAILABLE'
    try:
        async with a.timeout(45):
            while True:
                try:
                    if de:
                        # The first real DE request refreshes the RU WG endpoint.
                        await socks()
                    check_link(de)
                    profile.verify_active(plan)
                    return
                except (OSError, EOFError, RuntimeError, sp.SubprocessError) as err:
                    last = reason(err)
                    await a.sleep(.5)
    except TimeoutError:
        raise RuntimeError('WSS_HEALTH_FAILED ' + last) from None


async def send(w, code):
    w.write(code)
    await w.drain()


async def wait(r, code, timeout=60):
    async with a.timeout(timeout):
        await mtu.expect(r, code)


@contextlib.asynccontextmanager
async def connect():
    with bind(DE, CONTROL) as sock:
        async with a.timeout(10):
            await a.get_running_loop().sock_connect(sock, (RU, PORT))
            r, w = await a.open_connection(sock=sock)
        try:
            yield r, w
        finally:
            w.close()


async def client():
    check_link(True)
    plan = profile.plan(True)
    await socks()
    async with a.timeout(440), connect() as (r, w):
        await send(w, HELLO)
        await wait(r, b'BASE')
        before = await probe.measure('BASE')
        check_link(True)
        with transaction(True, plan) as token:
            await send(w, b'TRY')
            await wait(r, b'ARMED')
            await send(w, b'APPLY')
            # RU has seen the request before the WSS carrying it goes away.
            await wait(r, b'ROTATE')
            await a.sleep(.7)
            advance(True, token)
            await healthy(True, plan)
            await wait(r, b'TEST', 90)
            after = await probe.measure('TRIAL')
            need(probe.accept(before, after), 'WSS_INSUFFICIENT_GAIN_OR_HIGH_RTT')
            await send(w, b'PASS')
            await wait(r, b'READY')
            for _ in range(3):
                await a.sleep(1)
                await socks()
            check_link(True)
            profile.verify_active(plan)
            await send(w, b'SAVE')
            await wait(r, b'SAVED')
            await send(w, b'DONE')
            await wait(r, b'OK')
            advance(True, token, commit=True)
    print('WSS_PAIR_ACTIVE', flush=True)


async def server():
    check_link(False)
    plan = profile.plan(False)
    control = a.get_running_loop().create_future()

    async def accept(r, w):
        peer = w.get_extra_info('peername')
        try:
            if peer[:2] == (DE, CONTROL) and not control.done():
                await wait(r, HELLO, 5)
                if not control.done():
                    control.set_result((r, w))
                    return
        except (RuntimeError, EOFError, OSError):
            pass
        w.close()

    listener = await a.start_server(accept, sock=bind(RU, PORT))
    try:
        print('RU_WSS_READY 15min', flush=True)
        r, w = await a.wait_for(control, timeout=900)
    finally:
        # Python 3.13+ wait_closed() also waits for our active control stream.
        listener.close()
    try:
        async with a.timeout(450):
            async with probe.serving():
                await send(w, b'BASE')
                await wait(r, b'TRY', 150)
            check_link(False)
            with transaction(False, plan) as token:
                await send(w, b'ARMED')
                await wait(r, b'APPLY')
                await send(w, b'ROTATE')
                advance(False, token)
                await healthy(False, plan)
                async with probe.serving():
                    await send(w, b'TEST')
                    await wait(r, b'PASS', 150)
                check_link(False)
                profile.verify_active(plan)
                await send(w, b'READY')
                await wait(r, b'SAVE')
                await send(w, b'SAVED')
                await wait(r, b'DONE')
                advance(False, token, commit=True)
                await send(w, b'OK')
    finally:
        w.close()
    print('RU_WSS_ACTIVE', flush=True)


async def execute(de):
    task = a.current_task()
    loop = a.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGHUP):
        loop.add_signal_handler(sig, task.cancel)
    await (client if de else server)()


def preflight(de):
    with locked():
        item = load(de)
    check_link(de)
    if item and item['status'] == 'active':
        profile.verify_active(item['plan'])
        if de:
            a.run(socks())
        print('WSS_ALREADY_ACTIVE', role(de))
        return False
    need(not item or item['status'] == 'restored', 'PENDING_WSS_USE_ROLLBACK')
    if item:
        print('WSS_RESTORED', role(de))
    plan = profile.plan(de)
    for name, pair in plan['params'].items():
        print(name, pair[0], '->', pair[1])
    if de:
        a.run(socks())
    print('WSS_READY', role(de))
    return True


def ru_service():
    return sp.run(['systemctl', 'is-active', '--quiet', UNIT], timeout=10).returncode == 0


def start_ru():
    need(not ru_service(), 'RU_WSS_ALREADY_WAITING')
    run('systemd-run', '--unit='+UNIT, '--collect', '--service-type=exec',
        '-p', 'RuntimeMaxSec=1450', '-p', 'TimeoutStopSec=30', '-p', 'MemoryMax=192M',
        '/usr/bin/python3', '-IB', str(Path(__file__).resolve()), 'ru', 'listen')
    for _ in range(60):
        if not ru_service():
            break
        pid = run('systemctl', 'show', '-p', 'MainPID', '--value', UNIT)
        lines = run('ss', '-Hln6tp', 'sport = :'+str(PORT)).splitlines()
        if any(RU in line and f'pid={pid},' in line for line in lines):
            print('RU_WSS_READY 15min')
            return
        time.sleep(.25)
    raise RuntimeError('CHECK_RU_SERVICE journalctl -u '+UNIT+' -n 20 --no-pager')


def main(args):
    os.umask(0o077)
    need(os.geteuid() == 0, 'ROOT_ONLY')
    need(args and args[0] in ('de', 'ru'), 'USE_ru_OR_de')
    de = args[0] == 'de'
    if len(args) == 3 and args[1] == 'guard':
        guard(de, args[2])
        return
    need(len(args) == 2 and args[1] in ('check', 'apply', 'rollback', 'listen'),
         'USE_check_apply_rollback')
    action = args[1]
    if action != 'rollback':
        need(Path('/etc/lastvn-central-de').is_file() == de, 'WRONG_NODE')
    if action == 'rollback' and not de and ru_service():
        run('systemctl', 'stop', UNIT)
    start = False
    with open('/run/lastvn-link-pace.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if action == 'rollback':
            with locked():
                item = load(de)
            if not item or item['status'] == 'restored':
                print('WSS_NOT_INSTALLED', role(de))
            else:
                restore(de)
        elif action == 'listen':
            need(not de, 'RU_ONLY')
            a.run(execute(False))
        elif preflight(de) and action == 'apply':
            if de:
                a.run(execute(True))
            else:
                start = True
    if start:
        start_ru()


def reason(exc):
    if isinstance(exc, BaseExceptionGroup):
        return reason(exc.exceptions[0])
    if isinstance(exc, RuntimeError):
        return str(exc)
    if isinstance(exc, sp.CalledProcessError):
        return f'{exc.cmd[0]} exited {exc.returncode}'
    return type(exc).__name__


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except (Exception, KeyboardInterrupt, a.CancelledError) as err:
        sys.exit('WSS_STOPPED ' + reason(err))
