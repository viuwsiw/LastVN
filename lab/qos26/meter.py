"""Loopback A/B of the DE LastOS Meter. Run unprivileged on a disposable host.

Separate sender, receiver and actual Meter.connection processes. No VPN,
WAN, HTB, SQL persistence or external accounts. Measure delivered TCP bytes,
then drain and verify both directions of every user's accounting exactly.
"""
import asyncio
import contextlib
import json
import math
import multiprocessing
import os
from pathlib import Path
import runpy
import selectors
import socket
import sqlite3
import threading
import time
import sys

HOST = '127.0.0.1'
ROOT = Path(__file__).resolve().parents[2]
WARMUP = .25
SECONDS = 1.2
BLOCK = bytes(131072)
CTX = multiprocessing.get_context('spawn')


async def gateway(pipe, port):
    file = ROOT / 'lastos-limits.py'
    if os.environ.get('MIXED_BASELINE') == '1':
        file = ROOT / 'pre-credit' / 'lastos-limits.py'
    source = runpy.run_path(str(file))
    meter = source['Meter']
    meter.connection.__globals__['GATEWAY_PORT'] = port
    with contextlib.closing(sqlite3.connect(':memory:')) as db:
        db.execute(source['UPLOAD_SCHEMA'])
        db.execute('CREATE TABLE usage(nick TEXT PRIMARY KEY,bytes INTEGER)')
        users = [meter('synthetic%d' % i, dict(mbps=0, quota=0), db) for i in range(16)]
        base = 16100 if '--paired' in sys.argv else 0
        if base:
            servers = []
            loop = asyncio.get_running_loop()
            relay = False
            for i,m in enumerate(users):
                def factory(m=m):
                    reader = source['RelayReader']() if relay else asyncio.StreamReader()
                    return asyncio.StreamReaderProtocol(reader, m.connection)
                servers.append(await loop.create_server(factory,HOST,base+i))
        else:
            servers = [await asyncio.start_server(m.connection, HOST, 0) for m in users]
        if '--ab' in sys.argv or '--sustained' in sys.argv:
            servers.extend([await source['listen_meter'](m, base+16+i if base else 0)
                            for i,m in enumerate(users)])
        pipe.send([s.sockets[0].getsockname()[1] for s in servers])
        while True:
            command = await asyncio.to_thread(pipe.recv)
            if command == 'stop':
                break
            if command == 'pid':
                pipe.send(os.getpid())
                continue
            if command == 'cpu':
                pipe.send(time.process_time())
                continue
            async with asyncio.timeout(4):
                while any(m.connections for m in users):
                    await asyncio.sleep(.005)
            if command == 'totals':
                pipe.send([(m.used, m.uploaded) for m in users])
            elif command == 'state':
                rss = int(Path('/proc/self/status').read_text().split('VmRSS:')[1].split()[0])
                pipe.send(dict(rss_kib=rss, fds=len(os.listdir('/proc/self/fd')),
                               open=sum(len(m.connections) for m in users)))
            else:
                relay = command.startswith('relay_')
                command = command.removeprefix('relay_')
                for i, m in enumerate(users):
                    cap = command == 'cap2000' or (command == 'mixed' and i == 13)
                    quota = command == 'quota' or (command == 'mixed' and i >= 14)
                    m.apply(dict(mbps=2000 if cap else 0, quota=(1 << 44) if quota else 0))
                pipe.send([(m.used, m.uploaded) for m in users])
        for server in servers:
            server.close()
            await server.wait_closed()


def forward(pipe, port):
    asyncio.run(gateway(pipe, port))


def sender(pipe, sockets):
    with selectors.DefaultSelector() as sel:
        for sock in sockets:
            sock.setblocking(False)
            sel.register(sock, selectors.EVENT_WRITE)
        pipe.send('ready')
        start, end = pipe.recv()
        cpu = None
        while (now := time.monotonic()) < end:
            if cpu is None and now >= start:
                cpu = time.process_time()
            for key, _ in sel.select(.02):
                with contextlib.suppress(BlockingIOError):
                    key.fileobj.send(BLOCK)
        pct = 100 * (time.process_time() - cpu) / (now - start)
        for sock in sockets:
            sock.shutdown(socket.SHUT_WR)
        pipe.send(pct)


@contextlib.contextmanager
def worker(target, arg):
    parent, child = CTX.Pipe()
    proc = CTX.Process(target=target, args=(child, arg))
    proc.start()
    child.close()
    try:
        yield parent
        proc.join(5)
        if proc.exitcode != 0:
            raise RuntimeError('child exit %s' % proc.exitcode)
    finally:
        parent.close()
        if proc.is_alive():
            proc.kill()
            proc.join()
        proc.close()


def rpc(pipe, msg):
    pipe.send(msg)
    if not pipe.poll(6):
        raise TimeoutError('meter RPC')
    return pipe.recv()


def probe(tx, rx, start, end, samples, done):
    time.sleep(max(0, start - time.monotonic()))
    while (now := time.monotonic()) < end:
        tx.sendall(b'x')
        if rx.recv(1) != b'x':
            return
        rx.sendall(b'y')
        if tx.recv(1) != b'y':
            return
        samples.append((time.monotonic() - now) * 1000)
        time.sleep(.005)
    done.set()


def measure(rx, start, end, pipe, observe=None):
    totals = [0] * len(rx)
    measured = [0] * len(rx)
    buf = bytearray(len(BLOCK))
    tick = start + 1
    with selectors.DefaultSelector() as sel:
        for i, sock in enumerate(rx):
            sock.setblocking(False)
            sel.register(sock, selectors.EVENT_READ, i)
        cpu = None
        pct = None
        while sel.get_map():
            now = time.monotonic()
            if observe and now >= tick and tick < end:
                observe(now - start, measured)
                tick += 1
            if now > end + 5:
                raise TimeoutError('sender drain')
            if now >= start and cpu is None:
                meter = rpc(pipe, 'cpu')
                cpu = time.process_time()
            if now >= end and pct is None:
                pct = 100 * (time.process_time() - cpu) / SECONDS
                meter_pct = 100 * (rpc(pipe, 'cpu') - meter) / SECONDS
            for key, _ in sel.select(.01):
                try:
                    n = key.fileobj.recv_into(buf)
                except BlockingIOError:
                    continue
                if not n:
                    sel.unregister(key.fileobj)
                    continue
                totals[key.data] += n
                if start <= time.monotonic() < end:
                    measured[key.data] += n
        if pct is None:
            pct = 100 * (time.process_time() - cpu) / SECONDS
            meter_pct = 100 * (rpc(pipe, 'cpu') - meter) / SECONDS
    return totals, measured, pct, meter_pct


def by_account(counts, users, flows):
    assert len(counts) == users * flows
    return [sum(counts[i:i+flows]) for i in range(0,len(counts),flows)]


def trial(listener, ports, pipe, mode, users, flows, direction, observer=None, *, source=sender):
    direct = mode == 'direct'
    baseline = rpc(pipe, mode)
    with contextlib.ExitStack() as stack:
        def pair(index):
            port = listener.getsockname()[1] if direct else ports[index + (16 if len(ports)==32 and mode.startswith('relay_') else 0)]
            client = stack.enter_context(socket.create_connection((HOST, port), timeout=3))
            peer = stack.enter_context(listener.accept()[0])
            for sock in (client, peer):
                sock.settimeout(3)
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 262144)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 262144)
            return (peer, client) if direction == 'down' else (client, peer)

        tx, rx = zip(*(pair(i // flows) for i in range(users * flows)))
        ping = pair(0)
        samples = []
        done = threading.Event()
        with worker(source, tx) as writer:
            if writer.recv() != 'ready':
                raise RuntimeError('sender not ready')
            start = time.monotonic() + WARMUP
            end = start + SECONDS
            echo = threading.Thread(target=probe, args=(*ping, start, end, samples, done))
            echo.start()
            writer.send((start, end))
            observe = (lambda t, v: observer(t, by_account(v,users,flows), samples)) if observer else None
            totals, measured, cpu, meter_cpu = measure(rx, start, end, pipe, observe)
            send_cpu = writer.recv()
            echo.join(4)
            if not done.is_set() or not samples or not all(measured):
                raise RuntimeError('missing probe or flow')
            if observer:
                observe(SECONDS, measured)
    final = rpc(pipe, 'totals')
    rates = []
    for i, (old, new) in enumerate(zip(baseline, final)):
        group = slice(i * flows, (i + 1) * flows)
        if i < users:
            rates.append(sum(measured[group]) * 8e-6 / SECONDS)
        expected = [0, 0]
        if not direct:
            if i == 0:
                expected = [len(samples)] * 2
            expected[direction == 'up'] += sum(totals[group])
        if [b-a for a, b in zip(old, new)] != expected:
            raise RuntimeError('accounting mismatch')
    row = dict(mode=mode, users=users, flows_per_user=flows, direction=direction,
               mbps=round(sum(rates), 2), user_mbps=[round(x, 2) for x in rates],
               p95_ms=round(sorted(samples)[math.ceil(.95 * len(samples))-1], 3),
               samples=len(samples), meter_cpu_pct=round(meter_cpu, 1),
               sender_cpu_pct=round(send_cpu, 1), receiver_cpu_pct=round(cpu, 1),
               bytes_checked=0 if direct else sum(totals) + 2 * len(samples))
    print('METER', json.dumps(row, separators=(',', ':')), flush=True)
    return row


def main():
    global SECONDS
    print('METER_CPUS', len(os.sched_getaffinity(0)), flush=True)
    with socket.create_server((HOST, 0)) as listener:
        listener.settimeout(3)
        with worker(forward, listener.getsockname()[1]) as pipe:
            ports = pipe.recv()
            if '--sustained' in sys.argv:
                SECONDS = 15
                for turn in range(12):
                    trial(listener, ports, pipe, 'relay_fast', 16, 4, 'up' if turn%2 else 'down')
                pipe.send('stop')
                print('METER_SUSTAINED_OK', flush=True)
                return
            for users, flows in [(1, 1), (1, 4), (4, 1), (16, 1), (16, 4)]:
                modes = ['direct', 'fast', 'quota']
                if users == 1:
                    modes.append('cap2000')
                for direction in ('down', 'up'):
                    if '--ab' in sys.argv:
                        modes = ['fast', 'relay_fast']
                        if users == 1 and flows == 1:
                            modes += ['quota', 'relay_quota','cap2000','relay_cap2000']
                        modes += ['relay_fast','fast']
                    for mode in modes:
                        trial(listener, ports, pipe, mode, users, flows, direction)
            pipe.send('stop')
    print('METER_ACCOUNTING_OK', flush=True)


if __name__ == '__main__':
    main()
