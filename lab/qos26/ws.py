"""Receiver goodput of one DE subscriber over an isolated 50 ms link.

Compare raw TCP, WS1, WS2 with Meter, and the same WS2 with the actual
HTB/FQ tree. Sixteen provisioned accounts, only one drawing traffic. The
target is a synthetic sender inside DE. No public destination, PostgreSQL, HAProxy,
DNS, geographical split or inter-node link enters these measurements.
"""
import asyncio
import contextlib
import hashlib
import json
import math
import os
from pathlib import Path
import pwd
import re
import runpy
import select
import signal
import socket
import socketserver
import sqlite3
import ssl
import subprocess as sp
import sys
import time
import tempfile
import uuid

SELF = Path(__file__).resolve()
ROOT = SELF.parents[2]
sys.path.insert(0, str(ROOT/'qos'))
import hq

mode, folder, de, cli, router = sys.argv[1:6]
work = Path(folder)
assert os.geteuid() == 0 and os.environ.get('RUNNER_TEMP') and work.is_dir()
assert all(re.fullmatch(r'lvws[dcr]\d+', name) for name in (de, cli, router))
assert len({os.stat('/run/netns/'+name).st_ino for name in (de, cli, router)} |
           {os.stat('/proc/1/ns/net').st_ino}) == 4
A, LOCAL, HOST = '192.0.2.1', '127.0.0.1', 'ws.invalid'
USER = pwd.getpwnam('nobody')
assert USER.pw_uid and USER.pw_gid
LIMITS = {f'lab{i}': dict(port=16100+i, mbps=0, quota=0) for i in range(16)}
LASTOS = runpy.run_path(str(ROOT/'lastos-limits.py'))
HZ = os.sysconf('SC_CLK_TCK')
LONG = os.environ.get('LONG') == '1'
PACING = os.environ.get('PACING') == '1'
CROWD = os.environ.get('CROWD') == '1'
if CROWD:
    sys.path.insert(0, str(SELF.parent))
    import crowd
SECONDS = 180 if LONG else 4


def cmd(ns, *argv, unprivileged=False):
    prefix = ['ip', 'netns', 'exec', ns]
    if unprivileged:
        prefix += ['setpriv', '--reuid', str(USER.pw_uid), '--regid', str(USER.pw_gid),
                   '--clear-groups', '--no-new-privs']
    return prefix + list(argv)


def run(ns, *argv):
    return sp.check_output(cmd(ns, *argv), timeout=10, text=True).strip()


def helper(action, *extra):
    return cmd(cli if action.startswith('read') else de, '/usr/bin/python3', '-IBu',
               str(SELF), action, folder, de, cli, router, *extra)


def drop_privileges():
    os.setgroups([])
    os.setgid(USER.pw_gid)
    os.setuid(USER.pw_uid)


class Send(socketserver.BaseRequestHandler):
    payload = b'Z' * 262144

    def handle(self):
        self.request.settimeout(8)
        try:
            kind = self.request.recv(1)
            if CROWD:
                crowd.transmit(self.request,kind,self.payload)
                return
            if kind != b'G':
                return
            while True:
                self.request.sendall(self.payload)
        except OSError:
            return


def receive():
    # Initiate the tunnel explicitly, require a valid reply on every stream,
    # warm up for one second, then count bytes at the client for four seconds.
    host, port, streams = sys.argv[6:]
    with contextlib.ExitStack() as stack:
        peers = [stack.enter_context(socket.create_connection((host, int(port)), timeout=5))
                 for _ in range(int(streams))]
        for s in peers:
            s.sendall(b'G')
        for s in peers:
            assert s.recv(1) == b'Z', 'missing bulk reply'
        totals = dict.fromkeys(peers, 0)
        buf = bytearray(262144)
        start = time.monotonic() + 1
        windows = [0]*SECONDS
        while time.monotonic() < start + SECONDS:
            ready, _, _ = select.select(peers, [], [], 2)
            assert ready, 'bulk stalled'
            for s in ready:
                n = s.recv_into(buf)
                assert n, 'early EOF'
                dt = time.monotonic()-start
                if 0 <= dt < SECONDS:
                    totals[s] += n
                    windows[int(dt)] += n
        elapsed = time.monotonic()-start
        assert min(totals.values()) > 0
        total = sum(totals.values())
        print(json.dumps(dict(bytes=total, seconds=elapsed, bits_per_second=total*8/elapsed,
                              per_sec=[round(b*8e-6,1) for b in windows])))


async def meter():
    drop_privileges()
    db = sqlite3.connect(':memory:')
    db.execute('CREATE TABLE usage(nick TEXT PRIMARY KEY, bytes INTEGER NOT NULL)')
    db.execute(LASTOS['UPLOAD_SCHEMA'])
    meters = [LASTOS['Meter'](name, item, db) for name, item in LIMITS.items()]
    loop = asyncio.get_running_loop()
    loop.add_signal_handler(signal.SIGUSR1, lambda: print(sum(m.used for m in meters), flush=True))
    async with contextlib.AsyncExitStack() as stack:
        for obj, item in zip(meters, LIMITS.values()):
            if os.environ.get('RELAY') == '1':
                listener = await LASTOS['listen_meter'](obj, item['port'])
            else:
                listener = await asyncio.start_server(obj.connection, LOCAL, item['port'])
            await stack.enter_async_context(listener)
        await asyncio.Event().wait()


def queues(enable):
    hq.STATE = work
    if enable:
        cfg = json.loads((ROOT/'qos/policy.json').read_text())
        cfg.update(cir=1)
        ports = [v['port'] for v in LIMITS.values()]
        if CROWD and os.environ.get('RELAY') == '1':
            cfg = hq.runtime(dict(cfg,scheduler='demand',flow_limit=32),ports,LIMITS)
        if CROWD and crowd.SMART:
            cfg = crowd.policy(hq,ports)
        hq.update(None, cfg, ports)
        assert hq.owned()
    else:
        hq.clear()
        assert hq.roots()[0]['kind'] == 'noqueue'


def configs():
    log = dict(loglevel='warning')
    clients = [dict(id=str(uuid.uuid4()), email=k) for k in LIMITS]
    def server(port, path, tag):
        node = dict(tag=tag, listen=LOCAL, port=port, protocol='vless',
                    settings=dict(clients=clients, decryption='none'),
                    streamSettings=dict(network='ws', wsSettings=dict(path=path)))
        return dict(log=log, inbounds=[node], outbounds=[dict(protocol='freedom', tag='direct')])
    ws1 = server(19449, '/one', 'ws1')
    ws2, gateway, _ = LASTOS['compile_configs'](server(16201, '/two', 'lastvn-tls-ws'), LIMITS)
    cert = work/'cert'
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    client = dict(log=log, inbounds=[], outbounds=[], routing=dict(rules=[]))
    tunnels = [('one', 5202, 19450, '/one',0), ('two', 5203, 19443, '/two',0)]
    if CROWD:
        tunnels = [(str(i),5300+i,19450,'/one',i) for i in range(len(clients))]
        tunnels.extend((str(i+100),5400+i,19443,'/two',i) for i in range(len(clients)))
        if crowd.EARLY:
            early_path = runpy.run_path(str(ROOT/'core-routing'/'ws_early.py'))['early_path']
            tunnels.extend([('ed1',5350,19450,early_path('/one'),0),
                            ('ed2',5450,19443,early_path('/two'),0)])
    for tag, port, public, path, index in tunnels:
        client['inbounds'].append(dict(tag=tag, listen=LOCAL, port=port,
            protocol='dokodemo-door', settings=dict(address=A, port=5201, network='tcp')))
        client['outbounds'].append(dict(tag=tag, protocol='vless', settings=dict(
            address=A, port=public, id=clients[index]['id'], encryption='none'),
            streamSettings=dict(network='ws', security='tls', wsSettings=dict(host=HOST, path=path),
                tlsSettings=dict(serverName=HOST, alpn=['http/1.1'], pinnedPeerCertSha256=pin,
                                 certificates=[dict(usage='verify', certificateFile=str(cert))]))))
        client['routing']['rules'].append(dict(type='field', inboundTag=[tag], outboundTag=tag))
    # The test destination is local to the isolated DE namespace. Xray's
    # built-in freedom guard rejects TEST-NET. Permit only this /32.
    gateway = json.loads(gateway)
    for doc in (ws1, gateway):
        doc['outbounds'][0]['settings'] = dict(finalRules=[
            dict(action='allow', network='tcp', port='5201', ip=[A+'/32']),
            dict(action='block', ip=['0.0.0.0/0','::/0'])])
    return dict(ws1=json.dumps(ws1).encode(), ws2=ws2, gateway=json.dumps(gateway).encode(),
                client=json.dumps(client).encode())


def nginx():
    size = int(os.environ.get('LAB_PROXY_KIB','16'))
    assert size in (4,16,64)
    text = '''daemon off;
master_process off;
pid nginx.pid;
error_log stderr error;
events { worker_connections 1024; }
http {
    access_log off;
    client_body_temp_path body;
    proxy_temp_path proxy;
    fastcgi_temp_path fastcgi;
    uwsgi_temp_path uwsgi;
    scgi_temp_path scgi;
'''
    for public, port, path in [(19450, 19449, 'one'), (19443, 16201, 'two')]:
        text += f'''    server {{
        listen {public} ssl;
        ssl_certificate {work}/cert;
        ssl_certificate_key {work}/key;
        server_name {HOST};
        location = /{path} {{
            proxy_pass http://{LOCAL}:{port};
            proxy_http_version 1.1;
            proxy_buffer_size {size}k;
            proxy_buffers 4 {size}k;
            proxy_set_header Host $host;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection "upgrade";
            proxy_buffering off;
        }}
    }}
'''
    return text + '}\n'


@contextlib.contextmanager
def services():
    procs = {}
    def launch(name, argv, config=None, **options):
        proc = sp.Popen(argv, cwd=work, stdin=sp.PIPE if config else sp.DEVNULL,
                        env=dict(os.environ, SSL_CERT_FILE=str(work/'cert')), **options)
        procs[name] = proc
        if config:
            proc.stdin.write(config)
            proc.stdin.close()
    try:
        launch('source', helper('send'))
        launch('iperf', cmd(de, 'iperf3', '-4', '-s', '-p', '5210', unprivileged=True), stdout=sp.DEVNULL)
        launch('meter', helper('meter'), stdout=sp.PIPE)
        for tag, cfg in configs().items():
            ns = cli if tag == 'client' else de
            launch(tag, cmd(ns, str(work/'xray'), 'run', '-c', 'stdin:', unprivileged=True),
                   cfg)
        nginx_dir = work/'nginx'
        nginx_dir.mkdir(mode=0o700, exist_ok=CROWD)
        os.chown(nginx_dir, USER.pw_uid, USER.pw_gid)
        os.chown(work/'key', USER.pw_uid, USER.pw_gid)
        config = work/'nginx.conf'
        config.write_text(nginx())
        config.chmod(0o444)
        launch('nginx', cmd(de, 'nginx', '-p', str(nginx_dir)+'/', '-e', 'stderr',
                            '-c', str(config), unprivileged=True))
        for _ in range(100):
            for name, p in procs.items():
                assert p.poll() is None, name+' unexpectedly exited'
            dests = run(de, 'ss', '-Hln4t')
            srcs = run(cli, 'ss', '-Hln4t')
            if (all(':'+str(port)+' ' in dests for port in
                    (19443, 19450, 19449, 16201, 16115, 16099, 5201, 5210))
                    and all(':'+str(port)+' ' in srcs for port in
                            ((5300,5315,5400,5415) if CROWD else (5202,5203)))):
                break
            time.sleep(.05)
        else:
            raise TimeoutError('listeners failed to start')
        yield procs
    finally:
        for p in procs.values():
            if p.poll() is None:
                p.terminate()
        for p in procs.values():
            try:
                p.wait(timeout=3)
            except sp.TimeoutExpired:
                p.kill()
                p.wait()


def accounted(proc):
    proc.send_signal(signal.SIGUSR1)
    assert select.select([proc.stdout], [], [], 4)[0]
    return int(proc.stdout.readline())


def cpu(procs):
    def ticks(pid):
        values = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
        return sum(map(int, values[11:13]))/HZ
    return {k: ticks(p.pid) for k, p in procs.items()}


def retrans(proc):
    data = Path(f'/proc/{proc.pid}/net/snmp').read_text().splitlines()
    names, values = (s.split() for s in data if s.startswith('Tcp:'))
    return int(values[names.index('RetransSegs')])


def downbytes():
    rows = json.loads(run(de, 'tc', '-s', '-j', 'class', 'show', 'dev', 'lo'))
    row, = [r for r in rows if r.get('handle') == 'ab00:101']
    return row.get('stats', row)['bytes']


def measured(procs, kind, streams, link, mode, wmax):
    port = {'iperf': 5210, 'raw': 5201, 'ws1': 5202, 'ws2': 5203, 'ws2hq': 5203}[kind]
    target = A if kind in ('raw', 'iperf') else LOCAL
    public = {5201: 5201, 5210: 5210, 5202: 19450, 5203: 19443}[port]
    for ns in (cli, de):
        run(ns, 'ip', 'tcp_metrics', 'flush', 'all')
    # Allow TCP resets from the previous bulk client to reach the sender.
    time.sleep(.35)
    baseline = accounted(procs['meter'])
    prior = downbytes() if kind == 'ws2hq' else 0
    old = cpu(procs)
    segs = retrans(procs['nginx'])
    start = time.monotonic()
    ping_log = tempfile.TemporaryFile(mode='w+')
    ping = sp.Popen(cmd(cli, 'ping', '-i', '.05', '-n', A), stdout=ping_log, text=True)
    stats = []
    rss = []
    try:
        args = (cmd(cli, 'iperf3', '-c', target, '-p', str(port), '-P', str(streams),
                    '-R', '-O', '1', '-t', '4', '-J') if kind == 'iperf'
                else helper('read', target, str(port), str(streams)))
        with sp.Popen(args, stdout=sp.PIPE, text=True) as test:
            try:
                for _ in range(SECONDS):
                    time.sleep(1)
                    if LONG:
                        rss.append(int(Path(f"/proc/{procs['meter'].pid}/status").read_text().split('VmRSS:')[1].split()[0]))
                    if test.poll() is not None:
                        break
                    rows = run(de, 'ss', '-HtinO', 'state', 'established', 'sport = :'+str(public))
                    for line in rows.splitlines():
                        fields = dict(re.findall(r'\b(snd_wnd|bytes_acked|cwnd|mss|rtt):([\d.]+)', line))
                        if int(fields.get('bytes_acked', 0)) > 1_000_000:
                            stats.append({k: float(v) for k, v in fields.items()})
                raw = test.communicate(timeout=14)[0]
            finally:
                if test.poll() is None:
                    test.kill()
    finally:
        ping.send_signal(signal.SIGINT)
        ping.wait(timeout=4)
        ping_log.seek(0)
        out = ping_log.read()
        ping_log.close()
    elapsed = time.monotonic()-start
    spent = {k: round((t-old[k])*100/elapsed, 1) for k, t in cpu(procs).items()}
    if not raw:
        raise RuntimeError(f'{kind} client exit {test.returncode}')
    report = json.loads(raw)
    if test.returncode or 'error' in report:
        raise RuntimeError(report.get('error', test.returncode))
    end = report['end']['sum_received'] if kind == 'iperf' else report
    rtt = sorted(map(float, re.findall(r'time[=<]([\d.]+) ms', out)))
    counted = accounted(procs['meter'])-baseline
    assert (counted >= end['bytes'] if port == 5203 else counted == 0), (kind, counted)
    assert len(rtt) > 40 and end['seconds'] >= 3 and end['bytes'] > 0
    qbytes = 0
    if kind == 'ws2hq':
        qbytes = downbytes() - prior
        # Meter counts writes including bytes still queued when the client
        # stops. Only delivered payload must have traversed the HTB leaf.
        assert qbytes >= end['bytes'], (qbytes, counted, end['bytes'])
    result = dict(path=kind, streams=streams, link_mbps=link, wmem=mode, max_bytes=wmax,
                  mbps=round(end['bits_per_second']/1e6, 1),
                  p95_ms=rtt[math.ceil(.95*len(rtt))-1], probes=len(rtt),
                  retrans=retrans(procs['nginx'])-segs, meter_bytes=counted,
                  hq_leaf_bytes=qbytes, cpu_pct=spent, samples=len(stats),
                  max_peer_window=int(max((r.get('snd_wnd', 0) for r in stats), default=0)),
                  max_cwnd_bytes=int(max((r.get('cwnd', 0)*r.get('mss', 0) for r in stats), default=0)))
    result.update(sec_mbps=end.get('per_sec', []), meter_rss=rss)
    print('WS_RESULT', json.dumps(result, separators=(',', ':')), flush=True)


def probe():
    wmem = run(de, 'sysctl', '-n', 'net.ipv4.tcp_wmem').split()
    print('WS_SYSTEM', wmem, run(cli, 'sysctl', '-n', 'net.ipv4.tcp_rmem'),
          run(de, 'sysctl', '-n', 'net.ipv4.tcp_congestion_control'))
    # Set receiver headroom for the sender-only A/B. The stock run retains
    # the OS defaults on both ends. The unshaped link is still CPU-limited.
    rmem = run(cli, 'sysctl', '-n', 'net.ipv4.tcp_rmem').split()
    with services() as procs:
        for link in [int(os.environ['LAB_LINK'])]:
            for dev in ('de', 'client'):
                args = ['rate', '1000mbit'] if link else []
                run(router, 'tc', 'qdisc', 'add', 'dev', dev, 'root', 'netem',
                    'limit', '12000', 'delay', '25ms', *args)
                print('WS_LINK', dev, run(router, 'tc', 'qdisc', 'show', 'dev', dev))
            choices = [('stock', int(wmem[2])), ('4M', 4 << 20), ('16M', 16 << 20)]
            if PACING:
                # Only test the sender in the synthetic DE network namespace.
                choices = [(cc+'-'+str(mb)+'M',mb << 20) for cc,mb in [
                    ('cubic',16),('bbr',16),('bbr',12),('bbr',8),('cubic',8),
                    ('bbr',8),('bbr',12),('bbr',16),('cubic',16)]]
            for name, mx in choices:
                if LONG and name != '16M':
                    continue
                if PACING:
                    cc = name.split('-')[0]
                    run(de, 'tc', 'qdisc', 'replace', 'dev', 'edge', 'root', 'fq')
                    run(de, 'sysctl', '-qw', 'net.ipv4.tcp_congestion_control='+cc)
                    assert run(de,'sysctl','-n','net.ipv4.tcp_congestion_control') == cc
                rx = rmem[2] if name == 'stock' else str(max(32 << 20, int(rmem[2])))
                run(cli, 'sysctl', '-qw', 'net.ipv4.tcp_rmem='+' '.join([*rmem[:2], rx]))
                run(de, 'sysctl', '-qw', 'net.ipv4.tcp_wmem='+' '.join([*wmem[:2], str(mx)]))
                for kind in ('raw', 'ws1', 'ws2', 'ws2hq', 'iperf'):
                    if (LONG or PACING) and kind != 'ws2hq':
                        continue
                    if kind == 'iperf' and name != 'stock':
                        continue
                    if kind == 'ws2hq':
                        sp.run(helper('enable'), check=True)
                    try:
                        for streams in ((1,) if LONG else (1, 4)):
                            measured(procs, kind, streams, link, name, mx)
                    finally:
                        if kind == 'ws2hq':
                            sp.run(helper('disable'), check=True)
    print('WS_PROBE_OK')


if CROWD and mode == 'tick':
    assert os.stat('/proc/self/ns/net').st_ino == os.stat('/run/netns/'+de).st_ino
    crowd.run_ticks(hq)
elif CROWD and mode == 'probe':
    crowd.run_all(sys.modules[__name__])
elif CROWD and mode == 'read':
    assert os.stat('/proc/self/ns/net').st_ino == os.stat('/run/netns/'+cli).st_ino
    drop_privileges()
    crowd.read(*map(int,sys.argv[6:]))
elif mode == 'probe':
    probe()
elif mode == 'read':
    assert os.stat('/proc/self/ns/net').st_ino == os.stat('/run/netns/'+cli).st_ino
    drop_privileges()
    receive()
else:
    assert os.stat('/proc/self/ns/net').st_ino == os.stat('/run/netns/'+de).st_ino
    if mode == 'send':
        drop_privileges()
        class BulkServer(socketserver.ThreadingTCPServer):
            # The next profile reuses this port after a server-initiated probe close.
            allow_reuse_address = True
            request_queue_size = 128
        with BulkServer(('0.0.0.0', 5201), Send) as server:
            server.serve_forever()
    elif mode == 'meter':
        asyncio.run(meter())
    else:
        assert mode in ('enable', 'disable')
        queues(mode == 'enable')
