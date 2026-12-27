"""Coordinated DE/RU inner MTU trial. Only an explicit local invocation arms RU."""
import asyncio as a
import contextlib
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
from statistics import median
import subprocess as sp
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from link_pace import IFACE, RU, DE, bind, need, run, verify

OLD, NEW = 1280, 16384
PORT, CONTROL = 11088, 982
UNIT = 'lastvn-mtu-trial.service'
CONF = Path('/etc/wireguard/lv-ru6.conf')
BACK = Path('/root/lastvn-mtu-v1.conf')
BRIDGE = 'lastvn-ru6-ws'
BLOCK = bytes(range(256)) * 256
COUNT = 64
HELLO = b'LastVN-MTU/1\n'


def mtu(dev=IFACE):
    row, = json.loads(run('ip', '-j', 'link', 'show', 'dev', dev))
    return row['mtu']


def set_mtu(value):
    run('ip', 'link', 'set', 'dev', IFACE, 'mtu', str(value))
    need(mtu() == value, 'MTU_SET_FAILED')


def private(path):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o077,
         'CHECK_WG_FILE_PERMISSIONS')
    return path.read_bytes()


def candidate(body, de, peer):
    fields = {}
    section = None
    sections = []
    for line in body.decode().splitlines():
        line = line.partition('#')[0].strip()
        if not line:
            continue
        if line.startswith('['):
            section = line.lower()
            sections.append(section)
        else:
            key, eq, value = line.partition('=')
            need(section and eq, 'CHECK_WG_FORMAT')
            fields.setdefault((section, key.strip().lower()), []).append(value.strip())
    need(sections == ['[interface]', '[peer]'], 'CHECK_SINGLE_PEER')
    def single(key, expected, group='[interface]'):
        need(fields.get((group, key), []) == expected, 'CHECK_WG_' + key.upper())
    single('address', [(DE if de else RU) + '/128'])
    single('mtu', [str(OLD)])
    single('listenport', ['51877'])
    single('publickey', [peer], '[peer]')
    single('allowedips', [(RU if de else DE) + '/128'], '[peer]')
    single('endpoint', ['127.0.0.1:51878'] if de else [], '[peer]')
    need(not fields.get(('[interface]', 'saveconfig')), 'CHECK_SAVE_CONFIG')
    for fw in ('iptables', 'ip6tables'):
        rule = f'{fw} -w -I INPUT ! -i lo -p udp --dport 51877 -j DROP'
        need(rule in fields.get(('[interface]', 'postup'), []), 'CHECK_WG_LOOPBACK_GUARD')
    edited, n = re.subn(rb'(?im)^([ \t]*MTU[ \t]*=[ \t]*)1280(?=[ \t]*(?:#.*)?\r?$)',
                        rb'\g<1>16384', body)
    need(n == 1, 'CHECK_MTU_LINE')
    return edited


def changed(before, after):
    need(private(CONF) == before, 'LATER_CHANGE_PRESERVED')
    with tempfile.NamedTemporaryFile(dir=CONF.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            out.write(after)
            out.flush()
            os.fsync(out.fileno())
            out.close()
            need(private(CONF) == before, 'CONCURRENT_EDIT')
            os.replace(tmp, CONF)
        finally:
            tmp.unlink(missing_ok=True)


def services(de):
    for name in ('wg-quick@lv-ru6', BRIDGE, 'lastos-limits' if de else 'lastvn-ru6-egress'):
        need(run('systemctl', 'is-active', name) == 'active', 'INACTIVE ' + name)
    for fw in ('iptables', 'ip6tables'):
        run(fw, '-w', '3', '-C', 'INPUT', '!', '-i', 'lo', '-p', 'udp', '--dport', '51877', '-j', 'DROP')
    return int(run('systemctl', 'show', '-p', 'MainPID', '--value', BRIDGE))


def inspect_link(de):
    verify(de)
    rows = run('wg', 'show', IFACE, 'endpoints').splitlines()
    need(len(rows) == 1, 'CHECK_SINGLE_PEER')
    peer, endpoint = rows[0].split()
    need(re.fullmatch(r'127\.0\.0\.1:[0-9]+', endpoint) and
         (not de or endpoint == '127.0.0.1:51878'), 'NON_LOCAL_WG_ENDPOINT')
    need(run('wg', 'show', IFACE, 'listen-port') == '51877' and mtu('lo') >= NEW + 128,
         'CHECK_WG_TRANSPORT')
    pid = services(de)
    sockets = run('ss', '-Huanp', 'sport = :' + endpoint.split(':')[1]).splitlines()
    need(pid > 0 and any(endpoint in s.split() and '127.0.0.1:51877' in s.split()
                         and f'pid={pid},' in s for s in sockets), 'CHECK_WSS_SOCKET')
    return peer


def preflight(de):
    peer = inspect_link(de)
    body = private(CONF)
    if BACK.exists() or BACK.is_symlink():
        old = private(BACK)
        if body == candidate(old, de, peer) and mtu() == NEW:
            print('MTU_ALREADY_ACTIVE', NEW)
            return None
        need(body == old, 'BACKUP_CONFLICT')
    need(mtu() == OLD, 'CHECK_LIVE_MTU')
    return body, candidate(body, de, peer), peer


def backup(old):
    if not BACK.exists():
        with BACK.open('xb') as f:
            f.write(old)
            f.flush()
            os.fsync(f.fileno())
    need(private(BACK) == old, 'BACKUP_CONFLICT')


def rollback(de):
    if not BACK.exists():
        print('NO_MTU_BACKUP')
        return
    verify(de)
    peers = run('wg', 'show', IFACE, 'peers').splitlines()
    need(len(peers) == 1, 'CHECK_SINGLE_PEER')
    old = private(BACK)
    new = candidate(old, de, peers[0])
    now = private(CONF)
    need(now in (new, old) and mtu() in (OLD, NEW), 'LATER_CHANGE_PRESERVED')
    if now == new:
        changed(new, old)
    if mtu() == NEW:
        set_mtu(OLD)
    print('MTU_RESTORED', OLD)


@contextlib.contextmanager
def trial(de, plan):
    old, new, peer = plan
    need(inspect_link(de) == peer and private(CONF) == old and mtu() == OLD, 'PRECHECK_CHANGED')
    backup(old)
    saved = False
    def commit():
        nonlocal saved
        need(mtu() == NEW and inspect_link(de) == peer, 'LINK_CHANGED')
        changed(old, new)
        saved = True
    try:
        set_mtu(NEW)
        yield commit
        need(saved, 'COMMIT_MISSING')
    except BaseException:
        rollback(de)
        raise


async def expect(r, msg):
    need(await r.readexactly(len(msg)) == msg, 'PEER_PROTOCOL_ERROR')


async def send(r, w):
    for _ in range(COUNT):
        w.write(BLOCK)
        await w.drain()
    await expect(r, b'K')


async def receive(r, w):
    for _ in range(COUNT):
        need(await r.readexactly(len(BLOCK)) == BLOCK, 'PAYLOAD_MISMATCH')
    w.write(b'K')
    await w.drain()


def check_mss(w, jumbo):
    mss = w.get_extra_info('socket').getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG)
    need((15000 <= mss <= NEW) if jumbo else (0 < mss <= OLD), 'CHECK_TUNNEL_MSS')


async def socks():
    async with a.timeout(6):
        r, w = await a.open_connection(RU, 11086, local_addr=(DE, 0))
        try:
            w.write(b'\x05\x01\x00')
            await expect(r, b'\x05\x00')
        finally:
            w.close()


@contextlib.asynccontextmanager
async def connect(port=0):
    with bind(DE, port) as s:
        await a.get_running_loop().sock_connect(s, (RU, PORT))
        r, w = await a.open_connection(sock=s)
        try:
            yield r, w
        finally:
            w.close()


async def stream(upload, jumbo):
    async with connect() as (r, w):
        check_mss(w, jumbo)
        w.write(b'U' if upload else b'D')
        await (send if upload else receive)(r, w)


async def measure(jumbo):
    values = [[], []]
    for _ in range(3):
        for slot, upload in enumerate((True, False)):
            start = time.monotonic()
            async with a.timeout(25):
                async with a.TaskGroup() as tasks:
                    for _ in range(4):
                        tasks.create_task(stream(upload, jumbo))
            values[slot].append(4 * COUNT * len(BLOCK) * 8 / 1e6 / (time.monotonic()-start))
            await a.sleep(.2)
        print('TRIAL' if jumbo else 'BASE', 'DE_RU %.1f RU_DE %.1f Mbps' %
              (values[0][-1], values[1][-1]), flush=True)
    return list(map(median, values))


def accept(before, after):
    ratios = [v / u for u, v in zip(before, after)]
    print('MEDIAN DE_RU %.1f -> %.1f RU_DE %.1f -> %.1f Mbps' %
          (before[0], after[0], before[1], after[1]), flush=True)
    return min(ratios) >= .9 and max(ratios) >= 1.1


async def client(plan):
    await socks()
    async with a.timeout(380), connect(CONTROL) as (r, w):
        w.write(HELLO)
        await expect(r, b'BASE')
        before = await measure(False)
        w.write(b'TRY')
        await expect(r, b'TEST')
        with trial(True, plan) as commit:
            await socks()
            after = await measure(True)
            need(accept(before, after), 'MTU_SKIPPED_INSUFFICIENT_GAIN')
            await socks()
            w.write(b'SAVE')
            await expect(r, b'SAVED')
            commit()
            w.write(b'DONE')
            await w.drain()
            await expect(r, b'OK')
    print('MTU_PAIR_ACTIVE', NEW, flush=True)


async def server(plan):
    control = a.get_running_loop().create_future()
    budget = 0
    jumbo = False

    async def handle(r, w):
        nonlocal budget
        try:
            address, port, *_ = w.get_extra_info('peername')
            if address != DE:
                return
            async with a.timeout(30):
                if port == CONTROL and not control.done():
                    await expect(r, HELLO)
                    control.set_result((r, w))
                    return
                if not control.done() or budget <= 0:
                    return
                budget -= 1
                check_mss(w, jumbo)
                direction = await r.readexactly(1)
                if direction == b'U':
                    await receive(r, w)
                elif direction == b'D':
                    await send(r, w)
        except (OSError, EOFError, TimeoutError, RuntimeError):
            pass
        finally:
            if port != CONTROL or not control.done() or control.cancelled() or control.result()[1] != w:
                w.close()

    listener = await a.start_server(handle, sock=bind(RU, PORT))
    async with listener:
        print('RU_MTU_READY 15min', flush=True)
        r, w = await a.wait_for(control, timeout=900)
        try:
            async with a.timeout(390):
                budget = 24
                w.write(b'BASE')
                await expect(r, b'TRY')
                need(budget == 0, 'BASE_INCOMPLETE')
                with trial(False, plan) as commit:
                    jumbo = True
                    budget = 24
                    w.write(b'TEST')
                    await expect(r, b'SAVE')
                    need(budget == 0, 'TRIAL_INCOMPLETE')
                    commit()
                    w.write(b'SAVED')
                    await expect(r, b'DONE')
                    w.write(b'OK')
                    await w.drain()
        finally:
            w.close()
    print('RU_MTU_ACTIVE', NEW, flush=True)


def start_ru():
    run('systemd-run', '--unit=' + UNIT, '--collect', '--service-type=exec',
        '-p', 'RuntimeMaxSec=1350', '-p', 'NoNewPrivileges=yes', '-p', 'MemoryMax=128M',
        '/usr/bin/python3', '-IB', str(Path(__file__).resolve()), 'listen')
    for _ in range(40):
        if RU in run('ss', '-Hln6t', 'sport = :' + str(PORT)):
            print('RU_MTU_READY 15min')
            return
        time.sleep(.25)
    raise RuntimeError('CHECK_RU_MTU_SERVICE')


async def execute(main, plan):
    loop = a.get_running_loop()
    task = a.current_task()
    for sig in (signal.SIGTERM, signal.SIGHUP):
        loop.add_signal_handler(sig, task.cancel)
    await main(plan)


def main(args):
    need(os.geteuid() == 0, 'ROOT_ONLY')
    need(len(args) in (1, 2) and args[0] in ('ru', 'de', 'listen')
         and (len(args) == 1 or args[1] in ('check', 'rollback')), 'USE_RU_DE_CHECK_ROLLBACK')
    de = args[0] == 'de'
    need(Path('/etc/lastvn-central-de').is_file() == de, 'WRONG_NODE')
    os.umask(0o077)
    if args[1:] == ['rollback'] and not de:
        if sp.run(['systemctl', 'is-active', '--quiet', UNIT]).returncode == 0:
            run('systemctl', 'stop', UNIT)
    if args == ['ru']:
        if preflight(False):
            start_ru()
        return
    with open('/run/lastvn-link-pace.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args[1:] == ['rollback']:
            rollback(de)
        else:
            plan = preflight(de)
            if plan and len(args) == 1:
                a.run(execute(client if de else server, plan))
            elif plan:
                print('MTU_READY', OLD, '->', NEW)


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except RuntimeError as err:
        sys.exit(str(err))
    except (OSError, EOFError, sp.SubprocessError, ExceptionGroup) as err:
        sys.exit('MTU_STOPPED ' + type(err).__name__ + ' check both nodes')
