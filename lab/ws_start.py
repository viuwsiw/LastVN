"""Isolated SOCKS -> VLESS/WS -> echo. No real destination is contacted."""
import argparse
import asyncio as a
import json
import os
from pathlib import Path
import socket
import statistics
import subprocess
import tempfile
import time
import uuid
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ws_candidate import early_path


def field(tag, data):
    n = len(data)
    prefix = bytearray([tag])
    while n >= 128:
        prefix.append(128 | (n & 127))
        n >>= 7
    prefix.append(n)
    return bytes(prefix) + data


def asset(path, snapshot):
    if snapshot:
        names = [s.replace('[.]', '.') for s in snapshot.read_text(encoding='utf-8-sig').splitlines()[4:] if s]
    else:
        names = [f'sample{i}.invalid' for i in range(147651)]
    print('feed entries',len(names),'+ one synthetic control')
    names.append('deny.invalid')
    entries = b''.join(field(18,b'\x08\x03'+field(18,h.encode('ascii'))) for h in names)
    path.write_bytes(field(10,field(10,b'PHISHING')+entries))


HOST = '127.0.0.1'


def port():
    with socket.socket() as s:
        s.bind((HOST,0))
        return s.getsockname()[1]


async def echo(r,w):
    try:
        if await r.read(4096):
            w.write(b'Y')
            await w.drain()
    finally:
        w.close()


async def proxy(r,w,backend,delay):
    src,dst = await a.open_connection(HOST,backend)

    async def pump(reader,writer):
        queue = a.Queue()
        async def receive():
            while True:
                data = await reader.read(65536)
                await queue.put((time.perf_counter()+delay,data))
                if not data:
                    return
        task = a.create_task(receive())
        try:
            while True:
                deadline,data = await queue.get()
                await a.sleep(max(0,deadline-time.perf_counter()))
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        except ConnectionError:
            pass
        finally:
            task.cancel()
            writer.close()
    await a.gather(pump(r,dst),pump(src,w))


async def request(client,name):
    r,w = await a.open_connection(HOST,client)
    try:
        w.write(b'\x05\x01\x00')
        if await r.readexactly(2) != b'\x05\x00':
            raise ValueError('SOCKS')
        start = time.perf_counter()
        w.write(b'\x05\x01\x00\x03'+bytes([len(name)])+name+b'\x01\xbb')
        await r.readexactly(10)
        w.write(b'GET / HTTP/1.1\r\nHost: '+name+b'\r\n\r\n')
        await w.drain()
        if await r.read(1) != b'Y':
            return None
        return (time.perf_counter()-start)*1000
    finally:
        w.close()


def config(client,backend,relay,dest,feed,early):
    uid = str(uuid.uuid4())
    ws = dict(network='ws',wsSettings=dict(path='/bench'))
    inbound = dict(listen=HOST,port=backend,tag='server',protocol='vless',
                   settings=dict(clients=[dict(id=uid)],decryption='none'),streamSettings=ws,
                   sniffing=dict(enabled=True,routeOnly=True,destOverride=['http','tls','quic']))
    tunnel = dict(protocol='vless',tag='ws',settings=dict(vnext=[dict(address=HOST,port=relay,
                  users=[dict(id=uid,encryption='none')])]),streamSettings=dict(network='ws',
                  wsSettings=dict(path=early_path('/bench') if early else '/bench')))
    rules = [dict(type='field',inboundTag=['client'],outboundTag='ws')]
    if feed:
        for p in ['80','443','1-65535']:
            rules.append(dict(type='field',domain=['ext:lab.dat:PHISHING'],port=p,outboundTag='block'))
    rules.append(dict(type='field',inboundTag=['server'],outboundTag='echo'))
    return dict(log=dict(loglevel='warning'),routing=dict(rules=rules),
                inbounds=[dict(listen=HOST,port=client,protocol='socks',tag='client'),inbound],
                outbounds=[dict(protocol='blackhole',tag='block'),tunnel,
                dict(protocol='freedom',tag='echo',settings=dict(redirect=f'{HOST}:{dest}',
                     finalRules=[dict(action='allow',network='tcp',ip=['127.0.0.1/32'],port=str(dest))]))])


async def bench(args,root,feed,early):
    client,backend,relay,dest = port(),port(),port(),port()
    path = root/'cfg.json'
    path.write_text(json.dumps(config(client,backend,relay,dest,feed,early)))
    async def forward(r,w):
        await proxy(r,w,backend,args.rtt/2000)
    async with await a.start_server(echo,HOST,dest), await a.start_server(forward,HOST,relay):
        start = time.perf_counter()
        proc = subprocess.Popen([args.xray,'run','-c',path],env=dict(os.environ,XRAY_LOCATION_ASSET=str(root)),
                                stdout=subprocess.DEVNULL)
        try:
            for _ in range(500):
                if proc.poll() is not None:
                    raise RuntimeError('Xray startup failed')
                try:
                    _,w = await a.open_connection(HOST,client)
                    w.close()
                    break
                except OSError:
                    await a.sleep(.02)
            startup = time.perf_counter()-start
            async def probe(name):
                return await a.wait_for(request(client,name),4)
            if await probe(b'allowed.invalid') is None:
                raise RuntimeError('positive control failed')
            if (await probe(b'deny.invalid') is None) != feed:
                raise RuntimeError('negative control failed')
            samples = []
            for i in range(args.count):
                samples.append(await probe(f'allowed{i}.invalid'.encode()))
            print(f'feed={feed} early={early} startup={startup:.2f}s n={len(samples)} '
                  f'p50={statistics.median(samples):.1f} p95={statistics.quantiles(samples,n=20,method="inclusive")[18]:.1f} ms',flush=True)
        finally:
            proc.terminate()
            proc.wait(timeout=10)


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('xray')
    parser.add_argument('--snapshot',type=Path)
    parser.add_argument('--count',type=int,default=30)
    parser.add_argument('--rtt',type=float,default=50)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        asset(root/'lab.dat',args.snapshot)
        for feed,early in [(False,False),(True,False),(True,True),(False,True)]:
            await bench(args,root,feed,early)


if __name__ == '__main__':
    a.run(main())
