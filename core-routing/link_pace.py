"""Measure DE -> RU over the private link and trial HTB + FQ-CoDel on DE only."""
import asyncio as a
import contextlib
import fcntl
import json
import math
import os
from pathlib import Path
import signal
import socket
from statistics import median
import subprocess as sp
import sys
import time
from typing import NamedTuple

IFACE = 'lv-ru6'
DE, RU, PORT = 'fd42:4c56:72::3', 'fd42:4c56:72::1', 11087
PROBE = 'lastvn-link-echo.service'
UNIT = Path('/etc/systemd/system/lastvn-link-pace.service')
EXE = Path('/usr/local/sbin/lastvn-link-pace')
ROOT, LEAF = '4c56:', '4c57:'
CLASS = ROOT + '1'
MB = 1024 * 1024
BLOCK = bytes(65536)
SIZE = 4 * MB


def need(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def run(*cmd):
    return sp.check_output(cmd, text=True, timeout=30).strip()


def verify(de):
    local, remote = (DE, RU) if de else (RU, DE)
    device, = json.loads(run('ip', '-j', '-6', 'addr', 'show', 'dev', IFACE))
    need('UP' in device['flags'] and any(x['local'] == local and x['prefixlen'] == 128
                                         for x in device['addr_info']), 'WRONG_LINK_ROLE')
    peers = [line.split()[1:] for line in run('wg', 'show', IFACE, 'allowed-ips').splitlines()]
    need([remote + '/128'] in peers and (not de or len(peers) == 1), 'UNEXPECTED_WG_PEERS')
    route, = json.loads(run('ip', '-j', '-6', 'route', 'get', remote, 'from', local))
    need(route.get('dev') == IFACE, 'WRONG_WG_ROUTE')


def bind(addr, port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, IFACE.encode() + b'\0')
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setblocking(False)
        s.bind((addr, port))
        return s
    except BaseException:
        s.close()
        raise


async def receive(reader, writer):
    try:
        if writer.get_extra_info('peername')[0] != DE:
            return
        async with a.timeout(25):
            mode = await reader.readexactly(1)
            if mode == b'U':
                for _ in range(SIZE // len(BLOCK)):
                    await reader.readexactly(len(BLOCK))
                writer.write(b'K')
            elif mode == b'E':
                writer.write(await reader.readexactly(len(BLOCK)))
            elif mode == b'P':
                for _ in range(4096):
                    writer.write(await reader.readexactly(64))
                    await writer.drain()
            await writer.drain()
    except (TimeoutError, EOFError, OSError):
        pass
    finally:
        writer.close()


async def serve():
    server = await a.start_server(receive, sock=bind(RU, PORT), backlog=256)
    async with server:
        await a.sleep(900)


def start_ru():
    verify(False)
    run('systemd-run', '--unit=' + PROBE, '--collect', '--service-type=exec',
        '-p', 'RuntimeMaxSec=900', '-p', 'NoNewPrivileges=yes', '-p', 'ProtectSystem=strict',
        '-p', 'ProtectHome=read-only', '-p', 'MemoryMax=128M', '-p', 'RestrictAddressFamilies=AF_INET6 AF_UNIX AF_NETLINK',
        '/usr/bin/python3', '-IB', str(Path(__file__).resolve()), 'serve')
    for _ in range(30):
        if RU in run('ss', '-Hln6t', 'sport = :' + str(PORT)) and run('systemctl', 'is-active', PROBE) == 'active':
            print('RU_PROBE_READY 15min')
            return
        time.sleep(0.2)
    raise RuntimeError('RU_LISTENER_FAILED')


@contextlib.asynccontextmanager
async def connect(mode):
    with bind(DE, 0) as s:
        await a.get_running_loop().sock_connect(s, (RU, PORT))
        reader, writer = await a.open_connection(sock=s)
        try:
            writer.write(mode)
            yield reader, writer
        finally:
            writer.close()
            await writer.wait_closed()


async def transfer(mode):
    async with connect(mode) as (r, w):
        if mode == b'U':
            for _ in range(SIZE // len(BLOCK)):
                w.write(BLOCK)
                await w.drain()
            need(await r.readexactly(1) == b'K', 'UPLOAD_INCOMPLETE')
        else:
            w.write(BLOCK)
            need(await r.readexactly(len(BLOCK)) == BLOCK, 'ECHO_MISMATCH')


class Sample(NamedTuple):
    upload: float
    burst: float
    delays: list


async def measure():
    async with connect(b'P') as (r, w):
        async def ping():
            now = time.monotonic()
            w.write(bytes(64))
            need(await r.readexactly(64) == bytes(64), 'PING_MISMATCH')
            return 1000 * (time.monotonic() - now)

        await ping()
        start = time.monotonic()
        await a.gather(*(transfer(b'U') for _ in range(4)))
        speed = 4 * SIZE * 8 / 1e6 / (time.monotonic() - start)
        await a.sleep(0.25)
        start = time.monotonic()
        bulk = a.gather(*(transfer(b'E') for _ in range(100)))
        delays = []
        try:
            while not bulk.done():
                delays.append(await ping())
            await bulk
            burst = 100 * len(BLOCK) * 8 / 1e6 / (time.monotonic() - start)
        finally:
            bulk.cancel()
            await a.gather(bulk, return_exceptions=True)
        return Sample(speed, burst, delays)


def sample(label):
    time.sleep(0.6)
    result = a.run(a.wait_for(measure(), timeout=25))
    print(label, 'UPLOAD_Mbps %.1f BURST_Mbps %.1f P95_ms %.1f N %d' %
          (*summary([result]), len(result.delays)), flush=True)
    return result


def summary(samples):
    times = sorted(t for s in samples for t in s.delays)
    return (median(s.upload for s in samples), median(s.burst for s in samples),
            times[math.ceil(0.95 * len(times)) - 1])


def target(samples):
    # Headroom over a measured one-way payload rate, never a lab constant.
    return math.ceil(1.15 * max(s.upload for s in samples))


def improved(before, after, rate):
    if any(sum(len(s.delays) for s in group) < 20 for group in (before, after)):
        return False
    if max(s.upload for s in before) > min(s.upload for s in before) * 1.35:
        return False
    u0, b0, p0 = summary(before)
    u1, b1, p1 = summary(after)
    if rate < max(s.upload for s in before) or u1 < u0 * 0.95 or b1 < b0 * 0.95 or p1 > p0 * 1.05:
        return False
    return (p1 <= p0 * 0.8 and p0 - p1 >= 5) or b1 >= b0 * 1.1


def tc(kind, op, *args):
    run('tc', kind, op, 'dev', IFACE, *args)


def queues():
    return json.loads(run('tc', '-j', 'qdisc', 'show', 'dev', IFACE))


def unused(rows):
    return len(rows) == 1 and rows[0]['kind'] == 'noqueue' and rows[0].get('root')


def own(rows, partial=False):
    expected = {('htb', ROOT, None), ('fq_codel', LEAF, CLASS)}
    # Between creating our HTB class and attaching FQ-CoDel Linux can expose
    # its implicit FIFO. Accept that zero-handle leaf only during setup recovery.
    found = {(q['kind'], q['handle'], q.get('parent')) for q in rows
             if not (partial and q.get('parent') == CLASS and q.get('handle') == '0:'
                     and q.get('kind') in ('pfifo', 'bfifo', 'pfifo_fast'))}
    return (found == expected or partial and found == {('htb', ROOT, None)}) and any(
        q.get('root') and q['handle'] == ROOT for q in rows)


def reset(partial=False):
    rows = queues()
    if unused(rows):
        return
    need(own(rows, partial), 'CUSTOM_QUEUE_PRESERVED')
    classes = run('tc', 'class', 'show', 'dev', IFACE).splitlines()
    need(all(c.split()[2] == CLASS for c in classes if c.startswith('class htb ')),
         'CUSTOM_CLASS_PRESERVED')
    tc('qdisc', 'del', 'root', 'handle', ROOT)
    need(unused(queues()), 'CHECK_DEFAULT_QUEUE')


def shape(rate):
    need(0 < rate < 1000000, 'INVALID_RATE')
    need(unused(queues()), 'CUSTOM_QUEUE_PRESERVED')
    speed = f'{rate}mbit'
    tc('qdisc', 'add', 'root', 'handle', ROOT, 'htb', 'default', '1')
    try:
        tc('class', 'add', 'parent', ROOT, 'classid', CLASS, 'htb', 'rate', speed,
           'ceil', speed, 'burst', '16k', 'cburst', '16k', 'quantum', '1500')
        tc('qdisc', 'replace', 'parent', CLASS, 'handle', LEAF, 'fq_codel')
        need(own(queues()), 'QUEUE_VERIFY_FAILED')
    except BaseException:
        reset(partial=True)
        raise


def service(rate):
    return f"""[Unit]
Description=LastVN measured DE to RU pacing
After=wg-quick@lv-ru6.service
BindsTo=wg-quick@lv-ru6.service
PartOf=wg-quick@lv-ru6.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/python3 -IB {EXE} boot {rate}
ExecStop=/usr/bin/python3 -IB {EXE} reset
[Install]
WantedBy=wg-quick@lv-ru6.service
"""


def installed():
    if not any(p.exists() or p.is_symlink() for p in (EXE, UNIT)):
        return None
    for p in (EXE, UNIT):
        need(p.is_file() and not p.is_symlink() and p.stat().st_uid == 0
             and not p.stat().st_mode & 0o022, 'CHECK_PACE_FILES')
    need(EXE.read_bytes() == Path(__file__).read_bytes(), 'CHECK_PACE_VERSION')
    body = UNIT.read_text()
    rate = int(body.split(' boot ', 1)[1].splitlines()[0])
    need(body == service(rate), 'CUSTOM_UNIT_PRESERVED')
    return rate


def remove():
    if installed() is None:
        print('NO_PERSISTENT_PACE')
        return
    run('systemctl', 'disable', '--now', UNIT.name)
    reset()
    UNIT.unlink()
    EXE.unlink()
    run('systemctl', 'daemon-reload')
    print('PACE_REMOVED')


def persist(rate):
    need(installed() is None, 'CHECK_EXISTING_PACE')
    with EXE.open('xb') as f:
        f.write(Path(__file__).read_bytes())
    try:
        with UNIT.open('x') as f:
            f.write(service(rate))
    except BaseException:
        EXE.unlink()
        raise
    try:
        run('systemctl', 'daemon-reload')
        run('systemctl', 'enable', '--now', UNIT.name)
        need(run('systemctl', 'is-active', UNIT.name) == 'active' and own(queues()), 'PACE_NOT_ACTIVE')
    except BaseException:
        remove()
        raise
    print('PACE_ACTIVE', rate, 'Mbit/s')


def trial():
    verify(True)
    rate = installed()
    if rate is not None:
        need(own(queues()) and run('systemctl', 'is-active', UNIT.name) == 'active', 'CHECK_PACE_SERVICE')
        print('PACE_UNCHANGED', rate, 'Mbit/s')
        return
    need(unused(queues()), 'CUSTOM_QUEUE_PRESERVED')
    baseline = [sample('BASE') for _ in range(2)]
    rate = target(baseline)
    print('TRIAL', rate, 'Mbit/s', flush=True)
    shape(rate)
    try:
        candidate = [sample('TEST') for _ in range(2)]
    finally:
        reset()
    baseline.append(sample('CONTROL'))
    if improved(baseline, candidate, rate):
        persist(rate)
    else:
        print('PACE_SKIPPED baseline restored')


def main():
    need(os.geteuid() == 0, 'ROOT_ONLY')
    args = sys.argv[1:]
    if args == ['ru']:
        start_ru()
    elif args == ['serve']:
        verify(False)
        a.run(serve())
    elif args == ['stop']:
        verify(False)
        if sp.run(['systemctl', 'is-active', '--quiet', PROBE]).returncode == 0:
            run('systemctl', 'stop', PROBE)
        print('RU_PROBE_STOPPED')
    elif args in (['de'], ['rollback']):
        need(Path('/etc/lastvn-central-de').is_file(), 'DE_ONLY')
        os.umask(0o022)
        with open('/run/lastvn-link-pace.lock', 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if args == ['de']:
                trial()
            else:
                remove()
    elif len(args) == 2 and args[0] == 'boot' and Path(__file__) == EXE:
        verify(True)
        shape(int(args[1]))
    elif args == ['reset'] and Path(__file__) == EXE:
        reset()
    else:
        raise RuntimeError('USE_ru_stop_de_rollback')


if __name__ == '__main__':
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, signal.default_int_handler)
    try:
        main()
    except RuntimeError as err:
        sys.exit(str(err))
