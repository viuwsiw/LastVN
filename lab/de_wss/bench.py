"""Linux only. Two independent netns, lab nginx/WSS and a metered VLESS hop."""
import asyncio as a
import json
from pathlib import Path
import runpy
import sqlite3
import statistics
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'core-routing'))
from ws_early import early_data
LO = '127.0.0.1'
WEB = 'ws.test'
PROFILES = [(1,19450,19449,'WebSocket 1 ⚡⚡'),(2,443,16201,'WebSocket 2 ⚡⚡ (AdBlock YT)')]


def state():
    return dict(log=dict(loglevel='warning',access='none'),inbounds=[],outbounds=[dict(tag='deny',protocol='blackhole')],
                routing=dict(rules=[]))


def config(work,delay):
    first = not (work/'client.json').exists()
    if not first:
        server = json.loads((work/'server.json').read_bytes())
        server['outbounds'][-1]['streamSettings']['sockopt']['happyEyeballs']['tryDelayMs'] = delay
        (work/'server.json').write_text(json.dumps(server))
        return
    server,client = state(),state()
    def route(cfg,origin,destination):
        cfg['routing']['rules'].append(dict(type='field',inboundTag=[origin],outboundTag=destination))
    def accept(port,tag,uid,**opts):
        server['inbounds'].append(dict(protocol='vless',listen=LO,port=port,tag=tag,
            settings=dict(clients=[dict(id=uid)],decryption='none'),**opts))
    nginx = []
    for num,port,local,label in PROFILES:
        uid = str(uuid.uuid4())
        path = f'/test{num}'
        nginx.append(f"""
        server {{
          listen 10.77.0.2:{port} ssl;
          server_name ws.test;
          ssl_certificate cert;
          ssl_certificate_key key;
          location = {path} {{
            proxy_pass http://127.0.0.1:{local};
            proxy_http_version 1.1;
            proxy_set_header Host $host;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection "upgrade";
            proxy_buffering off;
          }}
        }}""")
        accept(local,label,uid,streamSettings=dict(network='ws',wsSettings=dict(path=path)))
        route(server,label,'meter' if num==2 else 'origin')
        for early in (0,1):
            tag = f'ws{num}-{early}'
            client['inbounds'].append(dict(listen=LO,protocol='socks',settings={},port=10800+num+2*early,tag=tag))
            outbound = dict(tag=tag,protocol='vless',
                            settings=dict(address='10.77.0.2',port=port,id=uid,encryption='none'),
                            streamSettings=dict(network='ws',security='tls',tlsSettings=dict(serverName=WEB,
                                disableSystemRoot=True,certificates=[dict(usage='verify',
                                    certificate=(work/'cert').read_text().splitlines())],
                                alpn=['http/1.1']),wsSettings=dict(host=WEB,path=path)))
            if early:
                doc = early_data([dict(remarks='LastVN | 🇩🇪 '+label,outbounds=[outbound])])[0]
                outbound, = doc['outbounds']
                assert outbound['streamSettings']['wsSettings']['path'].endswith('?ed=2048')
            client['outbounds'].append(outbound)
            route(client,tag,tag)
    uid = str(uuid.uuid4())
    accept(16099,'gateway',uid,sniffing=dict(enabled=True,routeOnly=True,destOverride=['http','tls','quic']))
    server['outbounds'].append(dict(tag='meter',protocol='vless',
        settings=dict(address=LO,port=16100,id=uid,encryption='none')))
    route(server,'gateway','origin')
    server['dns'] = dict(hosts={'origin.test':['2001:db8::1','192.0.2.1']},servers=['localhost'])
    race = dict(prioritizeIPv6=True,interleave=1,tryDelayMs=delay,maxConcurrentTry=2)
    server['outbounds'].append(dict(tag='origin',protocol='freedom',
        settings=dict(finalRules=[dict(action='allow',network='tcp',ip=['192.0.2.1/32','2001:db8::1/128'],port='9090')]),
        streamSettings=dict(sockopt=dict(domainStrategy='ForceIP',happyEyeballs=race))))
    for name,obj in [('client',client),('server',server)]:
        (work/(name+'.json')).write_text(json.dumps(obj))
    (work/'nginx.conf').write_text('worker_processes 1; pid nginx.pid; error_log stderr warn; '
        'events { worker_connections 1024; } http { access_log off; '+'\n'.join(nginx)+'\n}')


async def meter():
    data = runpy.run_path(str(ROOT/'lastos-limits.py'))
    db = sqlite3.connect(':memory:')
    for table in ('usage','usage_upload'):
        db.execute(f'CREATE TABLE {table}(nick text primary key, bytes integer)')
    counter = data['Meter']('lab',dict(quota=0,mbps=0),db)
    counts = [0,0]
    async def echo(r,w):
        family = int(':' in w.get_extra_info('sockname')[0])
        counts[family] += 1
        try:
            if len(sys.argv) > 2 and sys.argv[2] == 'load':
                header = await r.readuntil(b'\r\n\r\n')
                if header.startswith(b'GET /bulk '):
                    for _ in range(96):
                        w.write(b'z'*65536)
                        await w.drain()
                    return
                w.write(header)
                await w.drain()
                return
            while chunk := await r.read(65536):
                w.write(chunk)
                await w.drain()
        finally:
            w.close()
    async with await a.start_server(counter.connection,LO,16100), \
            await a.start_server(echo,'192.0.2.1',9090), await a.start_server(echo,'2001:db8::1',9090):
        while True:
            await a.sleep(10)
            print('ACTIVITY v4/v6',counts,'meter',counter.uploaded,counter.used,flush=True)


async def once(port,size):
    r,w = await a.open_connection(LO,port)
    try:
        w.write(b'\x05\x01\x00')
        assert await r.readexactly(2) == b'\x05\x00'
        host = b'origin.test'
        start = time.monotonic()
        w.write(b'\x05\x01\x00\x03'+bytes([len(host)])+host+(9090).to_bytes(2,'big'))
        await r.readexactly(10)
        data = b'GET / HTTP/1.1\r\nHost: origin.test\r\n\r\n'+b'x'*size
        w.write(data)
        await w.drain()
        if await r.readexactly(len(data)) != data:
            raise RuntimeError('corrupt')
        return (time.monotonic()-start)*1000
    finally:
        w.close()


async def run(delay,condition):
    # Warm each independently. Alternate probes across normal and early paths.
    for load in ([0,12] if condition=='normal' else [0]):
        samples = {i:[] for i in range(1,5)}
        for rep in range(13):
            for early in ((0,1) if rep%2 else (1,0)):
                async def pair(i):
                    port = 10800+i+2*early
                    results = await a.gather(once(port,64),*(once(port,131072) for _ in range(load)))
                    if rep:
                        samples[i+2*early].append(results[0])
                await a.wait_for(a.gather(pair(1),pair(2)),10)
        for key,vals in samples.items():
            print('DE',delay,condition,'bulk',load,'WS',1+(key-1)%2,'ED',int(key>2),
                  'p50',round(statistics.median(vals),1),
                  'p95',round(statistics.quantiles(vals,n=20,method='inclusive')[18],1),flush=True)


if __name__ == '__main__':
    if sys.argv[1]=='config':
        config(Path(sys.argv[2]),int(sys.argv[3]))
    elif sys.argv[1]=='meter':
        a.run(meter())
    else:
        a.run(run(*sys.argv[2:]))
