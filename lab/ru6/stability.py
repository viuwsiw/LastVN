"""Only private lab addresses, no production WireGuard keys, accounts or logs."""
import asyncio as a
import os
from pathlib import Path
import socket
import ssl
import statistics
import subprocess
import sys
import time

from aiohttp import ClientSession, ClientTimeout, web
from link import relay
from reconnect import reconnect


def capacity(udp, mode, role):
    baseline = udp.getsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF)
    target = {'de2':2, 'de4':4, 'de8':8, 'de16':16, 'both':8,
              'iw4rx':2, 'iw6rx':2}.get(mode, 0)
    if role == 'RU':
        target = 2 if mode in ('rx','both','iw4rx','iw6rx') else 0
    if target*1048576 > baseline:
        # Linux doubles this request and may clamp at the current host cap.
        udp.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,target*524288)
    actual = udp.getsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF)
    if actual < baseline:
        raise RuntimeError('unexpected receive cap')
    print(role+'_RCVBUF',mode,baseline,actual,flush=True)


def server(mode):
    bridge = relay['bridge']
    async def buffered(ws, udp):
        capacity(udp,mode,'RU')
        await bridge(ws,udp)
    relay['server'].__globals__['bridge'] = buffered
    app = web.Application()
    app.router.add_get(relay['PATH'],relay['server'])
    web.run_app(app,host='127.0.0.1',port=19451,access_log=None)


async def client(mode,folder):
    context = ssl.create_default_context(cafile=str(folder/'cert'))
    async def once():
        async with ClientSession(timeout=ClientTimeout(total=10,sock_connect=5)) as session:
            async with session.ws_connect('wss://[fd12::2]:19450'+relay['PATH'],
                    ssl=context,heartbeat=20,compress=0,max_msg_size=65535) as ws:
                with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
                    capacity(udp,mode,'DE')
                    udp.bind(('127.0.0.1',51878))
                    udp.connect(('127.0.0.1',51877))
                    await relay['bridge'](ws,udp)
    if mode != 'stock':
        await reconnect(once)
    else:
        # Model the configured RestartSec=2 without process startup overhead.
        while True:
            try:
                await once()
            except OSError:
                pass
            await a.sleep(2)


async def connect():
    return await a.open_connection('fd13::2',9090)


async def probe(r,w,data):
    w.write(data)
    await w.drain()
    if await r.readexactly(len(data)) != data:
        raise ValueError('echo mismatch')


async def recover(mode):
    r,w = await connect()
    await probe(r,w,b'before')
    # Drop only the outer WS in the isolated lab namespace, leaving wg0 running.
    start = time.monotonic()
    proc = subprocess.run(['ss','-6','-HntK','state','established','dport = :19450'],
                          check=True,capture_output=True)
    if b'19450' not in proc.stdout:
        raise RuntimeError('no WSS socket reset')
    try:
        await probe(r,w,b'after')
        elapsed = (time.monotonic()-start)*1000
        print('LIVE_RECOVERY',mode,round(elapsed,1),'ms',flush=True)
    finally:
        w.close()


async def bench(mode,pid,worker):
    def cpu(pid):
        ticks = Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].split()
        return sum(map(int,ticks[11:13]))*1000/os.sysconf('SC_CLK_TCK')
    async def transfer(i):
        r,w = await connect()
        try:
            await probe(r,w,bytes([i])*65536)
        finally:
            w.close()
    if os.environ.get('SINGLE_TEST'):
        start = time.monotonic()
        await transfer(0)
        print('SINGLE_MS',mode,round((time.monotonic()-start)*1000,1))
    r,w = await connect()
    await probe(r,w,b'warm')
    before = cpu(pid)
    nginx = cpu(worker)
    start = time.monotonic()
    bulk = a.gather(*(transfer(i) for i in range(100)))
    times = []
    try:
        while not bulk.done():
            t = time.monotonic()
            await probe(r,w,b'x'*64)
            times.append(1000*(time.monotonic()-t))
        await bulk
        duration = time.monotonic()-start
        print('LOAD',mode,'Mbps',round(100*65536*8/1e6/duration,2),'cpu_ms',round(cpu(pid)-before),
              'nginx_ms',round(cpu(worker)-nginx),
              'samples',len(times),'median_ms',round(statistics.median(times),1),
              'max_ms',round(max(times),1),flush=True)
        print('PROBES',mode,*(round(v,1) for v in times),flush=True)
    finally:
        w.close()
        bulk.cancel()


if __name__ == '__main__':
    cmd,mode,directory = sys.argv[1:4]
    if cmd == 'server':
        server(mode)
    elif cmd == 'client':
        a.run(client(mode,Path(directory)))
    else:
        async def main():
            op = recover(mode) if cmd=='recover' else bench(mode,sys.argv[4],sys.argv[5])
            await a.wait_for(op,25)
        a.run(main())
