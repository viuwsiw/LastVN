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
SMART = os.environ.get('SMART') == '1'
STREAMS = int(os.environ.get('STREAMS','1'))
BUFFER = int(os.environ.get('BUFFER','16'))
DUAL = os.environ.get('DE_DUAL_WS') == '1'


def policy(hq,ports):
    base = json.loads(hq.Path(hq.__file__).with_name('policy.json').read_text())
    return hq.runtime(dict(base,scheduler='smart',target_mbps=2000,flow_limit=32,interval=1),ports,{})


def run_ticks(hq):
    ports = list(range(16100,16116))
    cfg = policy(hq,ports)
    prev = {}
    while True:
        rows = json.loads(hq.tc('-s -j class show dev lo'))
        data = {'time':time.monotonic()}
        for r in rows:
            if r.get('kind',r.get('class'))=='htb':
                data[r['handle']] = r.get('stats',r)['bytes']
                data[r['handle']+'q'] = r.get('stats',r).get('backlog',0)
        assert all('ab00:%x'%hq.account(p) in data for p in ports)
        hq.smart_tick(cfg,ports,prev,data)
        prev = data
        time.sleep(1)


def request(sock,kind):
    if SMART:
        # The source is persistent across cases. Pass the fanout in the
        # request so four streams together ask for one subscriber's rate.
        sock.sendall(b'GET /'+kind+str(STREAMS).encode()+b' HTTP/1.1\r\nHost: ws.invalid\r\nConnection: close\r\n\r\n')
    else:
        sock.sendall(kind)


def transmit(sock, kind, payload):
    streams = 1
    if SMART:
        data = kind
        while b'\r\n\r\n' not in data:
            block = sock.recv(256)
            if not block or len(data)>512:
                return
            data += block
        kind = data[5:6]
        streams = int(data[6:7])
        assert streams in (1,4)
    if kind == b'P':
        sock.sendall(b'Z')
        return
    if kind not in REQUESTS:
        return
    speed = REQUESTS[kind] * 125000 / streams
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
                request(client,b'P')
                if client.recv(1) != b'Z':
                    raise OSError('incomplete probe')
                samples.append((time.monotonic()-at)*1000)
        except OSError:
            errors.append(1)
        time.sleep(.075)


def read(port, users, background):
    kind = next(k for k,v in REQUESTS.items() if v==background)
    with contextlib.ExitStack() as stack:
        if DUAL:
            assert port==5400 and STREAMS==4 and SMART
        # Alternate profiles within each subscriber. The source still divides
        # one account's demand by its total stream count across both routes.
        peers = [stack.enter_context(socket.create_connection(
                 ('127.0.0.1', (5300 if DUAL and j%2 else port)+i),timeout=5))
                 for i in range(users) for j in range(STREAMS)]
        for i,s in enumerate(peers):
            request(s,kind if i>=STREAMS else (b'H' if SMART else b'G'))
        for s in peers:
            assert s.recv(1) == b'Z'
        totals = dict.fromkeys(peers,0)
        foreground = set(peers[:STREAMS])
        seconds = [0]*DURATION
        buf = bytearray(262144)
        start = time.monotonic()+2
        end = start+DURATION
        samples, errors, early, failed = [], [], [], []
        targets = [(port,end,samples,errors)]
        direct, direct_errors = [], []
        if DUAL:
            targets.append((5300,end,direct,direct_errors))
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
                    if s in foreground:
                        seconds[int(dt)] += n
        for thread in probes:
            thread.join(3)
            assert not thread.is_alive()
        assert samples and min(totals.values()) > 0
        rates = [round(sum(totals[s] for s in peers[i:i+STREAMS])*8e-6/DURATION,2)
                 for i in range(0,len(peers),STREAMS)]
        samples.sort()
        extra = {}
        if EARLY:
            early.sort()
            extra = dict(ed_errors=len(failed),ed_samples=len(early),
                         ed_p95=round(early[math.ceil(.95*len(early))-1],1) if early else None,
                         ed_median=round(early[len(early)//2],1) if early else None,
                         median=round(samples[len(samples)//2],1))
        if DUAL:
            direct.sort()
            assert direct and not direct_errors
            extra.update(ws1_p95=round(direct[math.ceil(.95*len(direct))-1],1),
                         ws1_samples=len(direct),ws1_errors=len(direct_errors),
                         ws1_mbps=round(sum(totals[s] for s in peers[1::2])*8e-6/DURATION,2),
                         ws2_mbps=round(sum(totals[s] for s in peers[::2])*8e-6/DURATION,2))
        print(json.dumps(dict(users=users,background=background if users>1 else 0,
            streams=STREAMS,buffer_mib=BUFFER,
            mbps=round(sum(rates),2), user_mbps=rates, primary=rates[0],
            primary_sec=[round(x*8e-6,1) for x in seconds], errors=len(errors),
            p95_ms=round(samples[math.ceil(.95*len(samples))-1],1),samples=len(samples),**extra)))


def counters(ws):
    rows = json.loads(ws.run(ws.de,'tc','-s','-j','class','show','dev','lo'))
    by_id = {r.get('handle'):r.get('stats',r)['bytes'] for r in rows
             if r.get('kind',r.get('class'))=='htb'}
    return [by_id[f'ab00:{257+2*i:x}'] for i in range(16)]


def measure_buffers(proc, stop, peaks):
    # Linux reports TCP pages globally. Use only a disposable isolated runner.
    while not stop.wait(.2):
        with open(f'/proc/{proc.pid}/net/sockstat') as f:
            tcp=next(line.split() for line in f if line.startswith('TCP:'))
        peaks.append(int(tcp[tcp.index('mem')+1])*os.sysconf('SC_PAGE_SIZE'))


def run_all(ws):
    for ns,field in [(ws.de,'wmem'),(ws.cli,'rmem')]:
        param = 'net.ipv4.tcp_'+field
        parts = ws.run(ns,'sysctl','-n',param).split()
        ws.run(ns,'sysctl','-qw',param+'='+' '.join([*parts[:2],str(BUFFER<<20)]))
    for dev in ('de','client'):
        ws.run(ws.router,'tc','qdisc','add','dev',dev,'root','netem',
               'limit','12000','delay','25ms','rate','25000mbit')
    cases = [(1,1000),(16,10),(16,250),(4,1000),(8,1000),(16,1000),(16,2000),(1,1000)]
    if SMART:
        cases = [(1,2000),(16,10),(2,2000),(4,2000),(8,2000),(12,2000),
                 (13,2000),(16,2000),(16,250),(1,2000)]
        if os.environ.get('WINDOWS') == '1':
            cases = [(1,2000),(2,2000),(4,2000),(8,2000),(1,2000)]
    compare_ws = SMART and os.environ.get('COMPARE_WS') == '1'
    if compare_ws:
        cases = [(1,2000),(5,250),(12,2000),(16,2000),(1,2000)]
    tune = compare_ws and os.environ.get('BUFFER_AB')=='1'
    memory_ab = tune and os.environ.get('TCP_POOL_AB')=='1'
    proxy_ab = memory_ab and os.environ.get('PROXY_AB')=='1'
    latency_ab = proxy_ab and os.environ.get('DE_LATENCY_AB')=='1'
    # Keep the remote receiver and simulated WAN fixed. Change DE only.
    trials = [('fq_codel',64),('fq',64),('fq',16),('fq_codel',16)]
    if tune:
        cases = [(1,2000),(16,2000),(16,2000),(1,2000)]
    series=[('ws2_old',5400,None),('ws2_new',5400,None),('ws1',5300,None)]
    if tune:
        series=[(name,port,kib) for name,port in [('ws2_new',5400),('ws1',5300)]
                for kib in ((1024,) if memory_ab else (1024,128))]
    if proxy_ab:
        series = series * (len(trials) if latency_ab else 3)
    if DUAL:
        assert latency_ab
        series=[('dual',5400,1024)]*4
    for step,(profile,port,initial) in enumerate(series):
        if latency_ab:
            os.environ['LAB_PROXY_KIB']='64'
            qdisc,ceiling = trials[step//2]
            if DUAL:
                qdisc,ceiling='fq_codel',64
                receive=(64,16,16,64)[step]
            ws.run(ws.de,'tc','qdisc','replace','dev','edge','root',qdisc)
            ws.run(ws.de,'sysctl','-qw','net.ipv4.tcp_congestion_control=bbr',
                   'net.ipv4.tcp_notsent_lowat=131072','net.ipv4.tcp_limit_output_bytes=4194304')
            assert ws.run(ws.de,'sysctl','-n','net.ipv4.tcp_congestion_control')=='bbr'
            assert ws.run(ws.de,'tc','qdisc','show','dev','edge').startswith('qdisc '+qdisc+' ')
        elif proxy_ab:
            os.environ['LAB_PROXY_KIB'] = str((4,16,64)[step//2])
        if SMART and profile not in ('ws2_new','dual') and not (compare_ws and port==5300):
            continue
        if EARLY and profile=='ws2_old':
            continue
        os.environ['RELAY'] = '1' if profile in ('ws2_new','dual') else '0'
        if tune:
            for field in ('rmem','wmem'):
                limit = receive<<20 if DUAL and field=='rmem' else 67108864
                ws.run(ws.de,'sysctl','-qw',f'net.ipv4.tcp_{field}=4096 {initial*1024} {limit}')
        with ws.services() as procs:
            ticker = None
            if port==5400:
                sp.run(ws.helper('enable'),check=True)
            try:
                if SMART and port==5400:
                    ticker = sp.Popen(ws.helper('tick'))
                variants = [(STREAMS,BUFFER)]
                if tune:
                    variants = [(1,64),(4,64)]
                    cases = [(1,2000),(16,2000)]
                if memory_ab:
                    cases = [(16,2000)]
                    variants = [(4,64),(4,16),(1,64)]
                if proxy_ab:
                    cases = [(1,2000),(16,2000)]
                    variants = [(4,64)]
                if latency_ab:
                    cases = [(1,2000),(16,250),(16,2000)]
                if os.environ.get('WINDOWS') == '1':
                    variants = [(1,16),(1,32),(4,16),(4,32)]
                for count,rate,streams,buffer in [(n,r,s,b) for n,r in cases for s,b in variants]:
                    for ns,field in [(ws.de,'wmem'),(ws.cli,'rmem')]:
                        param = 'net.ipv4.tcp_'+field
                        parts = ws.run(ns,'sysctl','-n',param).split()
                        cap=ceiling if latency_ab and ns==ws.de else buffer
                        ws.run(ns,'sysctl','-qw',param+'='+' '.join([*parts[:2],str(cap<<20)]))
                    os.environ.update(STREAMS=str(streams),BUFFER=str(buffer))
                    time.sleep(.6)
                    for ns in (ws.de,ws.cli):
                        ws.run(ns,'ip','tcp_metrics','flush','all')
                    if port==5400:
                        before = counters(ws)
                    base = ws.accounted(procs['meter'])
                    cpu = ws.cpu(procs)
                    extra={}
                    if proxy_ab:
                        retrans = ws.retrans(procs['nginx'])
                    if tune:
                        stop=threading.Event()
                        peaks=[]
                        sampler=threading.Thread(target=measure_buffers,args=(procs['meter'],stop,peaks),daemon=True)
                        sampler.start()
                    start = time.monotonic()
                    result = json.loads(sp.check_output(ws.helper('read',str(port),str(count),str(rate)),
                                                        timeout=35,text=True))
                    elapsed = time.monotonic()-start
                    if tune:
                        stop.set()
                        sampler.join(2)
                        assert len(peaks)>20
                        extra=dict(peak_mib=round(max(peaks)/2**20,2),initial_kib=initial)
                        if proxy_ab:
                            extra.update(proxy_kib=int(os.environ['LAB_PROXY_KIB']),
                                         retrans=ws.retrans(procs['nginx'])-retrans)
                            if latency_ab:
                                extra.update(qdisc=qdisc,de_wmem_mib=ceiling,cc='bbr')
                            if DUAL:
                                extra.update(de_rmem_mib=receive,trial=step)
                    spent = {k:round((v-cpu[k])*100/elapsed,1) for k,v in ws.cpu(procs).items()}
                    billed = ws.accounted(procs['meter'])-base
                    if port==5400:
                        assert billed >= result.get('ws2_mbps',result['mbps'])*DURATION*125000
                        delta = [a-b for a,b in zip(counters(ws),before)]
                        assert [i for i,n in enumerate(delta) if n>100000]==list(range(count)),delta
                    else:
                        assert billed==0
                    print('CROWD',json.dumps(dict(profile=profile,**result,cpu=spent,
                                                   meter_bytes=billed,**extra)),flush=True)
                    if EARLY:
                        assert result['ed_samples'] and not result['ed_errors']
                    if ticker:
                        assert ticker.poll() is None
            finally:
                if ticker:
                    ticker.terminate()
                    ticker.wait(timeout=5)
                if port==5400:
                    sp.run(ws.helper('disable'),check=True)
    print('CROWD_OK')
