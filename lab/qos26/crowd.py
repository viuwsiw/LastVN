"""One foreground 1 Gbit demand and up to 15 independent VLESS identities.

The same runner hosts the client, server, router and bulk generator. Results
bound this fixture only. Start via ws.sh on a disposable Ubuntu runner.
"""
import contextlib
import json
import math
import os
import select
import socket
import subprocess as sp
import threading
import time

REQUESTS = {b'L':10,b'M':250,b'G':1000,b'H':2000}
DURATION = 10
EARLY = os.environ.get('EARLY') == '1'


def transmit(sock, kind, payload):
    if kind == b'P':
        sock.sendall(b'Z')
        return
    if kind not in REQUESTS:
        return
    speed = REQUESTS[kind] * 125000
    chunk = memoryview(payload)[:min(len(payload),int(.004*speed))]
    at = time.monotonic()
    while True:
        sock.sendall(chunk)
        now = time.monotonic()
        at = max(now-.005,at+len(chunk)/speed)
        if at > now:
            time.sleep(at-now)


def probe(port, end, samples, errors):
    # New TCP + VLESS + WS + TLS connection for each request.
    while time.monotonic() < end-.25:
        at = time.monotonic()
        try:
            with socket.create_connection(('127.0.0.1',port),timeout=2) as client:
                client.sendall(b'P')
                if client.recv(1) != b'Z':
                    raise OSError('incomplete probe')
                samples.append((time.monotonic()-at)*1000)
        except OSError:
            errors.append(1)
        time.sleep(.075)


def read(port, users, request):
    kind = next(k for k,v in REQUESTS.items() if v==request)
    with contextlib.ExitStack() as stack:
        peers = [stack.enter_context(socket.create_connection(('127.0.0.1',port+i),timeout=5))
                 for i in range(users)]
        for i,s in enumerate(peers):
            s.sendall(kind if i else b'G')
        for s in peers:
            assert s.recv(1) == b'Z'
        totals = dict.fromkeys(peers,0)
        seconds = [0]*DURATION
        buf = bytearray(262144)
        start = time.monotonic()+2
        end = start+DURATION
        samples, errors, early, failed = [], [], [], []
        targets = [(port,end,samples,errors)]
        if EARLY:
            targets.append((port+50,end,early,failed))
        probes = [threading.Thread(target=probe,args=t,daemon=True) for t in targets]
        while time.monotonic() < end:
            if time.monotonic() >= start and probes[0].ident is None:
                for thread in probes:
                    thread.start()
            ready,_,_ = select.select(peers,[],[],2)
            assert ready
            for s in ready:
                n = s.recv_into(buf)
                assert n
                dt = time.monotonic()-start
                if 0 <= dt < DURATION:
                    totals[s] += n
                    if s is peers[0]:
                        seconds[int(dt)] += n
        for thread in probes:
            thread.join(3)
            assert not thread.is_alive()
        assert samples and min(totals.values()) > 0
        rates = [round(x*8e-6/DURATION,2) for x in totals.values()]
        samples.sort()
        extra = {}
        if EARLY:
            early.sort()
            extra = dict(ed_errors=len(failed),ed_samples=len(early),
                         ed_p95=round(early[math.ceil(.95*len(early))-1],1) if early else None,
                         ed_median=round(early[len(early)//2],1) if early else None,
                         median=round(samples[len(samples)//2],1))
        print(json.dumps(dict(users=users,background=request if users>1 else 0,
            mbps=round(sum(rates),2), user_mbps=rates, primary=rates[0],
            primary_sec=[round(x*8e-6,1) for x in seconds], errors=len(errors),
            p95_ms=round(samples[math.ceil(.95*len(samples))-1],1),samples=len(samples),**extra)))


def counters(ws):
    rows = json.loads(ws.run(ws.de,'tc','-s','-j','class','show','dev','lo'))
    by_id = {r.get('handle'):r.get('stats',r)['bytes'] for r in rows
             if r.get('kind',r.get('class'))=='htb'}
    return [by_id[f'ab00:{257+2*i:x}'] for i in range(16)]


def run_all(ws):
    for ns,field in [(ws.de,'wmem'),(ws.cli,'rmem')]:
        param = 'net.ipv4.tcp_'+field
        parts = ws.run(ns,'sysctl','-n',param).split()
        ws.run(ns,'sysctl','-qw',param+'='+' '.join([*parts[:2],str(16<<20)]))
    for dev in ('de','client'):
        ws.run(ws.router,'tc','qdisc','add','dev',dev,'root','netem',
               'limit','12000','delay','25ms','rate','25000mbit')
    cases = [(1,1000),(16,10),(16,250),(4,1000),(8,1000),(16,1000),(16,2000),(1,1000)]
    for profile,port in [('ws2_old',5400),('ws2_new',5400),('ws1',5300)]:
        if EARLY and profile=='ws2_old':
            continue
        os.environ['RELAY'] = '1' if profile=='ws2_new' else '0'
        with ws.services() as procs:
            if port==5400:
                sp.run(ws.helper('enable'),check=True)
            try:
                for count, rate in cases:
                    time.sleep(.6)
                    for ns in (ws.de,ws.cli):
                        ws.run(ns,'ip','tcp_metrics','flush','all')
                    if port==5400:
                        before = counters(ws)
                    base = ws.accounted(procs['meter'])
                    cpu = ws.cpu(procs)
                    start = time.monotonic()
                    result = json.loads(sp.check_output(ws.helper('read',str(port),str(count),str(rate)),
                                                        timeout=35,text=True))
                    elapsed = time.monotonic()-start
                    spent = {k:round((v-cpu[k])*100/elapsed,1) for k,v in ws.cpu(procs).items()}
                    billed = ws.accounted(procs['meter'])-base
                    if port==5400:
                        assert billed >= result['mbps']*DURATION*125000
                        delta = [a-b for a,b in zip(counters(ws),before)]
                        assert [i for i,n in enumerate(delta) if n>100000]==list(range(count)),delta
                    else:
                        assert billed==0
                    print('CROWD',json.dumps(dict(profile=profile,**result,cpu=spent,
                                                   meter_bytes=billed)),flush=True)
                    if EARLY:
                        assert result['ed_samples'] and not result['ed_errors']
            finally:
                if port==5400:
                    sp.run(ws.helper('disable'),check=True)
    print('CROWD_OK')
