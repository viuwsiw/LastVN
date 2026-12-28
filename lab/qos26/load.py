"""Disposable Linux HTB test. All accounts and endpoints are local and synthetic."""
import contextlib
import json
import os
from pathlib import Path
import socket
import statistics
import subprocess as sp
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
VARIANT = sys.argv[1]
sys.path.insert(0, str(ROOT / ({'demand':'demand-ref/', 'static':'static-ref/'}.get(VARIANT,'')) / 'qos'))
import hq
import metrics

LO = '127.0.0.1'
BASE = json.loads((ROOT/'qos/policy.json').read_text())
PORTS = list(range(16100,16164))


def pct(values, q):
    return round(sorted(values)[round(q*(len(values)-1))], 2)


def emit(kind, **row):
    print(kind, json.dumps(dict(mode=VARIANT, **row), separators=(',',':')), flush=True)


def tcp():
    data = Path('/proc/net/snmp').read_text().splitlines()
    a,b = [r.split()[1:] for r in data if r.startswith('Tcp:')]
    return dict(zip(a,map(int,b)))


def cpu():
    fields = Path('/proc/stat').read_text().splitlines()[0].split()[1:9]
    ticks = list(map(int,fields))
    return sum(ticks)-sum(ticks[3:5])


def memory():
    return int(
               Path('/proc/self/status').read_text().split('VmRSS:')[1].split()[0])


def probe(done, delays):
    # An additional bidirectional echo on the same pair of HTB leaves as user 0.
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((LO,18500))
        listener.listen()
        with socket.create_connection((LO,18500), timeout=1) as client, listener.accept()[0] as srv:
            srv.settimeout(1)
            for s in (client,srv):
                s.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
            try:
                while not done.wait(.018):
                    stamp = time.perf_counter()
                    client.sendall(b'x')
                    srv.sendall(srv.recv(1))
                    if client.recv(1) != b'x':
                        raise ConnectionError
                    delays.append((time.perf_counter()-stamp)*1000)
            except OSError:
                delays.append(1000)


@contextlib.contextmanager
def streams(ports, duration, target=0, flows=1, duplex=False):
    group = []
    try:
        for i,p in enumerate(ports):
            n = flows if i == 0 else 1
            args = ['iperf3','-c',LO,'-p',str(p),'-t',str(duration),'-J','-P',str(n),
                    '-l','32K','--bidir' if duplex else '-R']
            if target:
                args += ['-b',str(int(target*1e6/n))]
            log = tempfile.TemporaryFile()
            group.append((sp.Popen(args,stdout=log,stderr=sp.DEVNULL),log))
        yield group
    finally:
        for proc,log in group:
            log.close()
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=5)


def results(group):
    rows = []
    for proc, log in group:
        proc.wait(timeout=12)
        log.seek(0)
        data = json.load(log)
        if proc.returncode or 'error' in data:
            raise RuntimeError(data.get('error','iperf failed'))
        rows.append(data['end']['sum_received']['bits_per_second']/1e6)
    return rows


def sample(ports, prev):
    return metrics.sample(hq.STATE, ports, prev, hq.tc, hq.leaf)


def case(cfg, ports, n, target, sec, flows=1, duplex=False, phase='matrix'):
    if n > len(ports):
        return
    prev = sample(ports,{})
    start_drops = prev['drops']
    before_tcp = tcp()
    done, delays = threading.Event(), []
    th = threading.Thread(target=probe,args=(done,delays),daemon=True)
    th.start()
    start = time.monotonic()
    ticks = cpu()
    caps = {}
    rates = []
    try:
        with streams(ports[:n],sec,target,flows,duplex) as clients:
            for i in range(sec):
                time.sleep(max(0,start+i+1-time.monotonic()))
                row = sample(ports,prev)
                if VARIANT == 'static' and (i+1)%3 == 0:
                    metrics.balance(cfg,ports,prev,row,hq.leaf,hq.htb,caps)
                rate = []
                for d in (1,0):
                    keys = [f'ab00:{hq.leaf(p,d):x}' for p in ports[:n]]
                    rate.append([round((row[k]-prev[k])*8e-6/(row['time']-prev['time']),2) for k in keys])
                rates.append(rate)
                prev = row
            recv = results(clients)
    finally:
        done.set()
        th.join(timeout=2)
        for minor in caps:
            hq.htb(str(2+(minor%2)),minor,cfg['cir'],cfg['pir'],'change')
    assert len(delays)>sec*3 and min(recv)>0
    elapsed = time.monotonic()-start
    # In bidirectional mode sum_received is the client->server leg, so use tc for both directions.
    tc_rates = [sum(a) for a,b in rates[1:]]
    active = [statistics.mean(r[0][j] for r in rates[1:]) for j in range(n)]
    after_tcp = tcp()
    emit('LOAD',phase=phase,pool=cfg['pool'],registered=len(ports),users=n,mbps=target,seconds=sec,
         first_flows=flows,duplex=duplex,receiver=round(sum(recv),2),tc_down=round(sum(active),2),
         tc_up=round(statistics.mean(sum(b) for a,b in rates[1:]),2),user_min=round(min(active),2),
         user_max=round(max(active),2),first=round(active[0],2),user_med=pct(active,.5),
         jain=round(sum(active)**2/n/sum(x*x for x in active),4),
         cpu_cores=round((cpu()-ticks)/os.sysconf('SC_CLK_TCK')/elapsed,2),
         p95_ms=pct(delays,.95),p99_ms=pct(delays,.99),worst_sec=round(min(tc_rates),1),
         retrans=after_tcp['RetransSegs']-before_tcp['RetransSegs'],rss_kib=memory(),drops=prev['drops']-start_drops,
         sec_down=[round(v,1) for v in tc_rates],users_down=[round(v,1) for v in active])


def main():
    assert os.getuid()==0 and os.readlink('/proc/self/ns/net') != os.readlink('/proc/1/ns/net')
    assert [r['ifname'] for r in json.loads(sp.check_output(['ip','-j','link']))] == ['lo']
    sp.run(['ip','link','set','lo','up'],check=True)
    emit('HOST',cpus=len(os.sched_getaffinity(0)),kernel=os.uname().release)
    soak = sys.argv[2]=='soak'
    profiles = [(24000,16)] if soak else [(24000,8),(24000,16),(24000,32),(2400,16)]
    with tempfile.TemporaryDirectory() as folder, contextlib.ExitStack() as stack:
        hq.STATE = Path(folder)
        for port in PORTS[:32]:
            srv = sp.Popen(['iperf3','-s','-B',LO,'-p',str(port)],stdout=sp.DEVNULL)
            stack.callback(srv.wait,timeout=5)
            stack.callback(srv.terminate)
        time.sleep(.5)
        for pool,count in profiles:
            ports = PORTS[:count]
            cfg = dict(BASE,pool=pool,pir=pool,cir=1500 if VARIANT=='static' else 1)
            try:
                hq.validate(cfg,ports)
            except ValueError as err:
                emit('ADMISSION',pool=pool,registered=count,reason=str(err))
                continue
            try:
                hq.update(None,cfg,ports)
                for d,field in enumerate(('dst_port','src_port')):
                    hq.tc(f'filter add dev lo parent ab00: protocol ip pref {90+d} flower '
                          f'ip_proto tcp {field} 18500 classid ab00:{hq.leaf(ports[0],d):x}')
                if soak:
                    for idx in range(10):
                        case(cfg,ports,16,2000,45,phase=f'hot{idx}')
                        case(cfg,ports,1,1000,15,phase=f'recovery{idx}')
                elif count==8:
                    for n,t in [(1,1000),(8,250),(8,2000),(8,0)]:
                        case(cfg,ports,n,t,7)
                elif pool==2400:
                    for flow,bidir in [(1,False),(8,False),(1,True)]:
                        case(cfg,ports,16,0,9,flow,bidir)
                else:
                    for n,t in [(1,1000),(count,10),(count,250),(count,1000),(count,2000),(count,0)]:
                        case(cfg,ports,n,t,7)
            finally:
                hq.clear()
                assert hq.roots()[0]['kind']=='noqueue'
    print('QOS_CLEAN_EXIT')


if __name__ == '__main__':
    main()
