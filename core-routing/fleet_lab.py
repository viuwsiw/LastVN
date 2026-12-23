"""Twenty synthetic clients over real loopback transports. No deployment or public listeners."""
import argparse
import asyncio as a
from contextlib import ExitStack
from copy import deepcopy
import json
import os
from pathlib import Path
import random
import statistics
import subprocess as sp
import tempfile
import time
import uuid

import stream_lab as lab
import conference_lab as conf

BLOCK=32768
PROFILES=['ws','ru-de','ws','de-ru']*5
HOST=lab.HOST
clock=time.monotonic


def schedule(seed,seconds):
    rng=random.Random(seed)
    return [[rng.randint(10,600) for _ in range(seconds)] for _ in PROFILES]


async def echo(reader,writer,route=0):
    # Terminal SOCKS fixture, restricted to the documentation address.
    try:
        version,n=await reader.readexactly(2)
        if version!=5 or 0 not in await reader.readexactly(n):
            return
        writer.write(bytes([5,0]))
        header=await reader.readexactly(10)
        if header==bytes([5,3,0,1,0,0,0,0,0,0]):
            return await conf.associate(reader,writer,route)
        if header!=bytes([5,1,0,1,192,0,2,1,1,187]):
            return
        writer.write(bytes([5,0,0,1,127,0,0,1,1,187]))
        while data:=await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except (OSError,a.IncompleteReadError):
        pass
    finally:
        writer.close()


async def setup(stack,root,args,app,udp_sink,relays):
    web,ws,split=lab.port(),lab.port(),lab.port()
    lab.nginx_config(root,web,ws)
    paths=[]
    for leg in range(2):
        model=lab.PathModel('clean')
        def accept(r,w,m=model,i=leg):
            task=a.create_task(m.relay(r,w,split,i))
            relays.add(task)
            task.add_done_callback(relays.discard)
        listener=await a.start_server(accept,HOST,0)
        stack.callback(listener.close)
        paths.append(listener.sockets[0].getsockname()[1])
    keys=[line.split(': ')[1] for line in sp.check_output([args.xray,'x25519'],text=True).splitlines()[:2]]
    templates={p:lab.config(root,p,[web] if p=='ws' else paths,web,app,
                            ws if p=='ws' else split,0,keys) for p in ('ws','de-ru')}
    client=dict(inbounds=[],outbounds=[],routing=dict(rules=[]),log=dict(loglevel='warning'))
    servers={}
    for p,cfg in templates.items():
        servers[p]=cfg['inbounds'][1]
        servers[p]['tag']=p
        servers[p]['settings']['clients']=[]
    ports=[]
    for i,profile in enumerate(PROFILES):
        p='ws' if profile=='ws' else 'de-ru'
        cfg=templates[p]
        entry=deepcopy(cfg['inbounds'][0])
        out=deepcopy(cfg['outbounds'][1])
        uid=str(uuid.uuid4())
        tag=f'device-{i}'
        entry.update(port=lab.port(),tag=tag)
        ports.append(entry['port'])
        out['tag']=tag
        out['settings']['id']=uid
        if profile=='ru-de':
            out['settings']['port']=paths[1]
            out['streamSettings']['xhttpSettings']['downloadSettings']['port']=paths[0]
        servers[p]['settings']['clients'].append(dict(id=uid))
        client['inbounds'].append(entry)
        client['outbounds'].append(out)
        client['routing']['rules'].append(dict(inboundTag=[tag],outboundTag=tag))
    server=dict(inbounds=list(servers.values()),outbounds=[templates['ws']['outbounds'][2]],log=client['log'])
    calls=conf.configure(root,client,server,templates["ws"],keys,app,udp_sink)
    mask=sorted(os.sched_getaffinity(0))
    if len(mask)<2:
        raise RuntimeError('Two CPUs required')
    prefix=['taskset','-c',','.join(map(str,mask[:2]))]
    procs=[lab.start(stack,prefix+[args.nginx,'-p',str(root)+'/', '-c','ng.conf'],root)]
    for name,cfg in [('server',server),('client',client)]:
        path=root/(name+'.json')
        path.write_text(json.dumps(cfg))
        procs.append(lab.start(stack,(prefix if name=='server' else [])+[args.xray,'run','-c',str(path)],root))
    await a.sleep(.4)
    if any(p.poll() is not None for p in procs):
        raise RuntimeError('Service startup failed')
    if len(set(ports))!=len(ports):
        raise RuntimeError('Port collision')
    return ports,procs,calls


async def device(pair,probe,rates,start,window,i,reconnect):
    stats=dict(sent=0,verified=0,ontime=0,probe_ms=[],interruptions=[])
    for attempt in range(4):
        try:
            if attempt:
                await a.sleep(.25)
                pair,probe=await reconnect(),await reconnect()
            await transfer(pair,probe,rates,start,window,i,stats)
            break
        except (OSError,a.IncompleteReadError,ExceptionGroup) as exc:
            if isinstance(exc,ExceptionGroup):
                network,fatal=exc.split((OSError,a.IncompleteReadError))
                if fatal:
                    raise
                exc=network.exceptions[0]
            stats['interruptions'].append(dict(at_s=round(clock()-start,3),reason=type(exc).__name__))
            pair[1].close()
            probe[1].close()
            if attempt==3 or clock()>=start+len(rates):
                raise RuntimeError(f'device {i} {PROFILES[i]} lost connection') from exc
    ontime=stats.pop('ontime')
    if not ontime or not stats['probe_ms']:
        raise RuntimeError('empty sample')
    return dict(device=i,profile=PROFILES[i],target=statistics.mean(rates),
                mbps=ontime*BLOCK*8e-6/len(rates),**stats)


async def transfer(pair,probe,rates,start,window,i,stats):
    reader,writer=pair
    pr,pw=probe
    credit=a.Semaphore(window)
    block=os.urandom(BLOCK)
    end=start+len(rates)
    sent=received=ontime=0
    samples=[]
    finished=a.Event()

    async def pump():
        nonlocal sent
        due=start
        while due<end:
            await a.sleep(max(0,due-clock()))
            await credit.acquire()
            now=clock()
            if now>=end:
                break
            writer.write(block)
            sent+=1
            due=max(due,now-.002)+BLOCK*8e-6/rates[max(0,int(now-start))]
            await writer.drain()
        finished.set()

    async def receive():
        nonlocal received,ontime
        while True:
            if finished.is_set() and received==sent:
                break
            if received==sent and clock()>=end:
                await finished.wait()
                continue
            if await reader.readexactly(BLOCK)!=block:
                raise ValueError('payload mismatch')
            received+=1
            ontime+=int(clock()<end)
            credit.release()

    async def ping():
        await a.sleep(max(0,start-clock())+i*.02)
        while clock()<end:
            t=clock()
            pw.write(b'P')
            await pw.drain()
            if await pr.readexactly(1)!=b'P':
                raise ValueError('probe mismatch')
            samples.append(round((clock()-t)*1000,2))
            await a.sleep(.5)

    try:
        async with a.TaskGroup() as group:
            group.create_task(pump())
            group.create_task(ping())
            rx=group.create_task(receive())
            await finished.wait()
            # A receiver may already be waiting for the first byte after the final block.
            while received<sent:
                await a.sleep(.005)
            rx.cancel()
    finally:
        stats['sent']+=sent
        stats['verified']+=received
        stats['ontime']+=ontime
        stats['probe_ms'].extend(samples)


async def trial(args,window,hybrid):
    # Keep strong references until all local forwarding tasks have finished.
    relays=set()
    try:
        return await run_fleet(args,window,hybrid,relays)
    finally:
        pending=list(relays)
        for task in pending:
            task.cancel()
        await a.gather(*pending,return_exceptions=True)


async def run_fleet(args,window,hybrid,relays):
    with ExitStack() as stack:
        root=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        (root/'logs').mkdir()
        sp.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
                '-subj','/CN='+lab.NAME,'-addext','subjectAltName=DNS:'+lab.NAME,
                '-keyout',root/'key.pem','-out',root/'cert.pem'],check=True,stderr=sp.DEVNULL)
        service=await a.start_server(echo,HOST,0)
        udp=await a.start_server(lambda r,w:echo(r,w,1),HOST,0)
        stack.callback(service.close)
        stack.callback(udp.close)
        with ExitStack() as clients:
            ports,procs,calls=await setup(stack,root,args,service.sockets[0].getsockname()[1],udp.sockets[0].getsockname()[1],relays)
            await a.gather(*(conf.verify(calls[True,6+i],route) for i,route in enumerate(conf.CHECKS.values())))
            rates=schedule(args.seed,args.seconds)
            async def connect(port):
                r,w=await a.open_connection(HOST,port)
                clients.callback(w.close)
                w.write(b'W')
                if await r.readexactly(1)!=b'W':
                    raise ValueError('warmup')
                return r,w
            async with a.timeout(40):
                pairs=await a.gather(*(connect(p) for p in ports*2))
            if not window:
                start=clock()+.2
                baseline=await a.gather(*(conf.call(calls[hybrid,i],i,hybrid,start,5) for i in range(6)))
                print(json.dumps(dict(window=0,seconds=5,hybrid=hybrid,calls=baseline,rows=[])),flush=True)
                return
            await a.sleep(1)
            start=clock()+.2
            async with a.timeout(args.seconds+30):
                data=await a.gather(*(conf.call(calls[hybrid,i],i,hybrid,start,args.seconds) for i in range(6)),*(device(pairs[i],pairs[i+20],r,start,window,i,lambda i=i:connect(ports[i])) for i,r in enumerate(rates)))
            rss=[int(Path(f'/proc/{p.pid}/status').read_text().split('VmHWM:')[1].split()[0]) for p in procs]
            print(json.dumps(dict(window=window,seconds=args.seconds,seed=args.seed,peak_kib=rss,hybrid=hybrid,calls=data[:6],rows=data[6:])),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('xray')
    parser.add_argument('nginx')
    parser.add_argument('--seconds',type=int,default=60)
    parser.add_argument('--seed',type=int,default=20261223)
    parser.add_argument('--window-kib',type=int,choices=(64,256,2048),help='run just one background budget')
    parser.add_argument('--media',choices=('ws','hybrid'),help='run just one media route')
    args=parser.parse_args()
    if not 1<=args.seconds<=3600:
        parser.error('seconds must be in [1,3600]')
    trials=[(0,False),(0,True),(64,False),(8,True),(2,False),(2,True),(8,False),(64,True)]
    if args.window_kib:
        trials=[pair for pair in trials if pair[0]*32==args.window_kib]
    if args.media:
        trials=[pair for pair in trials if pair[1]==(args.media=='hybrid')]
    failed=[]
    for window,hybrid in trials:
        try:
            a.run(trial(args,window,hybrid))
        except Exception as exc:
            failed.append((window,hybrid,type(exc).__name__))
            print(json.dumps(dict(window=window,hybrid=hybrid,error=str(exc)[:120])),flush=True)
    if failed:
        raise SystemExit(str(failed))
