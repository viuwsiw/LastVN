"""Isolated LastOS process-scaling experiment. No production config or traffic."""
import asyncio
import contextlib
import functools
import os
from pathlib import Path
import runpy
import socket
import sqlite3
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import meter

N = 100


async def serve(pipe, args):
    gateway, indices = args
    src = runpy.run_path(str(meter.ROOT / 'lastos-limits.py'))
    src['open_gateway'].__globals__['GATEWAY_PORT'] = gateway
    with contextlib.closing(sqlite3.connect(':memory:')) as db:
        db.execute(src['UPLOAD_SCHEMA'])
        db.execute('CREATE TABLE usage(nick TEXT PRIMARY KEY,bytes INTEGER)')
        accounts = {i:src['Meter'](str(i), dict(mbps=0, quota=0), db) for i in indices}
        async with contextlib.AsyncExitStack() as stack:
            ports = {}
            for i, account in accounts.items():
                server = await src['listen_meter'](account, 0)
                await stack.enter_async_context(server)
                ports[i] = server.sockets[0].getsockname()[1]
            pipe.send(ports)
            while True:
                op = await asyncio.to_thread(pipe.recv)
                if op == 'stop':
                    return
                if op == 'cpu':
                    pipe.send(time.process_time())
                    continue
                async with asyncio.timeout(4):
                    while any(a.connections for a in accounts.values()):
                        await asyncio.sleep(.005)
                if op == 'quota' and 0 in accounts:
                    a = accounts[0]
                    a.apply(dict(mbps=0, quota=a.used+a.uploaded+65536))
                if op == 'relay_cap':
                    for a in accounts.values():
                        a.apply(dict(mbps=1500, quota=0))
                pipe.send({i:(a.used,a.uploaded) for i,a in accounts.items()})


def launch(pipe, args):
    asyncio.run(serve(pipe, args))


class Group:
    """One port per account, no SO_REUSEPORT. Only parent writes settled snapshots."""
    def __init__(self, stack, count, gateway, db):
        self.db = db
        self.pipes = []
        self.procs = []
        self.ports = [None]*N
        for w in range(count):
            pipe, child = meter.CTX.Pipe()
            indices = list(range(w, N, count))
            proc = meter.CTX.Process(target=launch, args=(child,(gateway,indices)))
            proc.start()
            child.close()
            self.pipes.append(pipe)
            self.procs.append(proc)
            stack.callback(self.close, pipe, proc)
            assert pipe.poll(10)
            ports = pipe.recv()
            assert sorted(ports) == indices
            for i, port in ports.items():
                self.ports[i] = port
        assert None not in self.ports and len(set(self.ports)) == N

    @staticmethod
    def close(pipe, proc):
        if proc.is_alive():
            with contextlib.suppress(OSError):
                pipe.send('stop')
            proc.join(3)
            if proc.is_alive():
                proc.kill()
                proc.join()
        pipe.close()
        proc.close()

    def send(self, op):
        self.op = op
        for p in self.pipes:
            p.send(op)

    def poll(self, timeout):
        until = time.monotonic()+timeout
        return all(p.poll(max(0,until-time.monotonic())) for p in self.pipes)

    def recv(self):
        results = [p.recv() for p in self.pipes]
        if self.op == 'cpu':
            return sum(results)
        rows = {i:pair for r in results for i,pair in r.items()}
        assert len(rows)==N and sum(map(len,results))==N
        with self.db:
            self.db.executemany('INSERT OR REPLACE INTO settled VALUES (?,?,?)',
                                [(i,*pair) for i,pair in rows.items()])
        return self.db.execute('SELECT down,up FROM settled ORDER BY id').fetchall()


def paced(pipe, sockets, *, rate):
    # Independent byte budgets. No accumulated credit after a scheduling pause.
    for s in sockets:
        s.setblocking(False)
    pipe.send('ready')
    start,end = pipe.recv()
    budget = rate*125000
    due = [time.monotonic()]*len(sockets)
    block = memoryview(meter.BLOCK)[:int(.003*budget)]
    cpu = None
    while (now:=time.monotonic()) < end:
        if now>=start and cpu is None:
            cpu = time.process_time()
        for i,s in enumerate(sockets):
            if due[i] <= now:
                try:
                    due[i] = max(now-.003,due[i]) + s.send(block)/budget
                except BlockingIOError:
                    due[i] = now+.0003
        delay = min(due)-time.monotonic()
        if delay > 0:
            time.sleep(delay)
    for s in sockets:
        s.shutdown(socket.SHUT_WR)
    pipe.send(100*(time.process_time()-cpu)/(now-start))


def faults(group, server):
    def pair(i):
        tx = socket.create_connection((meter.HOST,group.ports[i]), timeout=3)
        rx = server.accept()[0]
        rx.settimeout(3)
        return tx,rx
    before = meter.rpc(group,'quota')[0]
    tx,rx = pair(0)
    with tx,rx:
        tx.sendall(bytes(65537))
        # A timed socket may return a partial chunk even with MSG_WAITALL.
        delivered = sum(map(len, iter(lambda: rx.recv(65537), b'')))
        assert delivered == 65536, delivered
    after = meter.rpc(group,'totals')[0]
    assert after == (before[0],before[1]+65536)
    # Fail closed. Never reconstruct a dead shard from potentially stale totals.
    a,b = pair(1)
    c,d = pair(2)
    with a,b,c,d:
        a.sendall(b'x')
        assert b.recv(1)==b'x'
        group.procs[1].kill()
        group.procs[1].join(3)
        assert group.procs[1].exitcode == -9
        assert b.recv(1)==b''
        c.sendall(b'y')
        assert d.recv(1)==b'y'
        try:
            socket.create_connection((meter.HOST,group.ports[1]),timeout=2).close()
        except ConnectionRefusedError:
            pass
        else:
            raise AssertionError('unexpected reassignment')
    print('QUOTA_EXACT SHARD_ISOLATED UNSAVED_BYTE_AFTER_KILL',flush=True)


def main():
    assert sys.flags.optimize == 0 and os.geteuid()!=0
    assert sys.argv[1:] == [os.readlink('/proc/self/ns/net')]
    assert [name for _,name in socket.if_nameindex()] == ['lo']
    print('CORES',len(os.sched_getaffinity(0)),flush=True)
    with tempfile.TemporaryDirectory() as root, socket.create_server((meter.HOST,0)) as server:
        server.settimeout(4)
        with contextlib.ExitStack() as stack:
            db = stack.enter_context(contextlib.closing(sqlite3.connect(':memory:')))
            db.execute('CREATE TABLE settled(id INTEGER PRIMARY KEY,down INTEGER,up INTEGER)')
            faults(Group(stack,4,server.getsockname()[1],db),server)
        for workers in (1,2,3,4):
            with contextlib.ExitStack() as stack:
                db = stack.enter_context(contextlib.closing(sqlite3.connect(Path(root)/str(workers))))
                db.execute('CREATE TABLE settled(id INTEGER PRIMARY KEY,down INTEGER,up INTEGER)')
                g = Group(stack,workers,server.getsockname()[1],db)
                for rate in (2000,250,10):
                    for users in (1,5,10,12,16,25,50,100):
                        meter.SECONDS = 2 if rate==2000 else 1
                        print('CASE',workers,rate,users,flush=True)
                        meter.trial(server,g.ports,g,'relay_fast',users,1,'down',
                                    source=functools.partial(paced,rate=rate))
                meter.SECONDS = 3
                for direction in ('down','up'):
                    row = meter.trial(server,g.ports,g,'relay_cap',1,4,direction)
                    assert row['mbps'] < 1520
                if workers==4:
                    faults(g,server)
    print('SCALING_OK')


if __name__ == '__main__':
    main()
