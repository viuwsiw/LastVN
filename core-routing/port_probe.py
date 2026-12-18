"""Loopback A/B of DE TLS transports. Synthetic VLESS IDs, temporary TLS CA, no external traffic."""
import hashlib
import ssl
import port_update
from contextlib import ExitStack
from pathlib import Path
import json
import os
import runpy
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time
import uuid

HERE = Path(__file__).resolve().parents[1]
HOST = '127.0.0.1'
NAME = '92-243-74-67.sslip.io'
BLOCK = b'a' * 65536


def sink(listener, count):
    # Synthetic SOCKS echo target. Never connect to the requested destination.
    with listener.accept()[0] as c, c.makefile('rb') as r:
        c.settimeout(12)
        r.read(r.read(2)[1])
        c.sendall(bytes([5,0]))
        atyp = r.read(4)[3]
        r.read(2+(r.read(1)[0] if atyp==3 else 4))
        c.sendall(bytes([5,0,0,1,127,0,0,1,1,187]))
        if r.read(1)!=b'x':
            return
        c.sendall(b'y')
        for _ in range(count):
            if r.read(len(BLOCK))!=BLOCK:
                return
        c.sendall(b'z')
        for _ in range(count):
            c.sendall(BLOCK)
        r.read(1)


def probe(nginx, haproxy, xray, size, transport, count):
    with ExitStack() as stack:
        root=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        (root/'logs').mkdir()
        def bind():
            s=stack.enter_context(socket.socket())
            s.bind((HOST,0))
            return s
        endpoint=bind()
        endpoint.listen()
        endpoint.settimeout(8)
        sockets=[bind() for _ in range(5)]
        direct,front,web,external,server=[s.getsockname()[1] for s in sockets]
        crt,key=root/'crt',root/'key'
        sp.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN='+NAME,
                '-addext','subjectAltName=DNS:'+NAME,'-out',crt,'-keyout',key],check=True,stderr=sp.DEVNULL)
        gen=runpy.run_path(str(HERE/'lastos-subscriptions.py'))['nginx_transports']
        site=gen(f'''server {{
    listen {HOST}:{web} ssl;
    server_name {NAME};
    ssl_certificate {crt};
    ssl_certificate_key {key};
    location / {{ return 404; }}
}}''',dict(path='/ws',grpc='test')).replace(':16202;',f':{server};').replace(':16201;',f':{server};')
        site=site.replace(port_update.WS, "")
        if size==16:
            site=port_update.tune(site,server)
        elif size:
            site=site.replace('        proxy_http_version',f'        proxy_buffer_size {size}k;\n        proxy_buffers 4 {size}k;\n        proxy_http_version')
        (root/'ng.conf').write_text('''daemon off; master_process off; pid logs/test.pid; error_log logs/error.log;
events {} http { access_log off; client_body_temp_path body; proxy_temp_path proxy;
fastcgi_temp_path fastcgi; uwsgi_temp_path uwsgi; scgi_temp_path scgi; '''+site+' }')
        ha=(HERE/'portal/front.cfg').read_text().replace('24000','128').replace('[::]:443 v4v6',f'{HOST}:{external}')
        (root/'ha.cfg').write_text(ha.replace(':19443',f':{web}').replace(':29443',':1'))
        stream=dict(network=transport)
        if transport=='reality':
            # Test only the local TLS target. Keys never leave the temporary lab.
            keys=sp.check_output([xray,'x25519'],text=True).splitlines()
            private,public=[line.split(':',1)[1].strip() for line in keys[:2]]
            stream=dict(network='raw',security='reality',realitySettings=dict(
                target=f'{HOST}:{web}',serverNames=[NAME],privateKey=private,shortIds=['0123456789abcdef']))
        elif transport=='ws':
            stream.update(wsSettings=dict(path='/ws'))
        else:
            stream.update(grpcSettings=dict(serviceName='test'))
        uid=str(uuid.uuid4())
        cfg=dict(inbounds=[dict(tag='server',listen=HOST,port=server,protocol='vless',
                          settings=dict(decryption='none',clients=[dict(id=uid)]),streamSettings=stream)],
                 outbounds=[dict(tag='sink',protocol='socks',settings=dict(servers=[dict(address=HOST,port=endpoint.getsockname()[1])]))],
                 routing=dict(rules=[dict(inboundTag=['server'],outboundTag='sink')]))
        if transport=='ws':
            stream=dict(stream,wsSettings=dict(path='/ws',host=NAME))
        paths=[('direct',direct,web),('front',front,external)]
        if transport=='reality':
            paths=[('direct',direct,server)]
        for tag,port,peer in paths:
            cfg['inbounds'].append(dict(tag=tag,listen=HOST,port=port,protocol='dokodemo-door',
                                         settings=dict(address='192.0.2.1',port=443,network='tcp')))
            tls=dict(serverName=NAME,pinnedPeerCertSha256=hashlib.sha256(ssl.PEM_cert_to_DER_cert(crt.read_text())).hexdigest(),certificates=[dict(usage='verify',certificateFile=str(crt))],alpn=['http/1.1' if transport=='ws' else 'h2'])
            cfg['outbounds'].append(dict(tag=tag,protocol='vless',settings=dict(vnext=[dict(address=HOST,port=peer,
                 users=[dict(id=uid,encryption='none')])]),streamSettings=dict(stream,security='tls',tlsSettings=tls)))
            if transport=='reality':
                cfg['outbounds'][-1]['streamSettings']=dict(network='raw',security='reality',
                    realitySettings=dict(serverName=NAME,fingerprint='chrome',password=public,shortId='0123456789abcdef'))
            cfg['routing']['rules'].append(dict(inboundTag=[tag],outboundTag=tag))
        (root/'x.json').write_text(json.dumps(cfg))
        for s in sockets:
            s.close()
        for cmd in ([nginx,'-p',str(root)+'/', '-c','ng.conf'],[haproxy,'-db','-f',str(root/'ha.cfg')],[xray,'run','-c',str(root/'x.json')]):
            p=sp.Popen(cmd,stdout=sp.DEVNULL,env=dict(os.environ,SSL_CERT_FILE=str(crt)))
            stack.callback(p.wait)
            stack.callback(p.terminate)
            time.sleep(.25)
            if p.poll() is not None:
                raise RuntimeError('Test service failed')
        if transport=='ws':
            port_update.probe({'path':'/ws'}, (web,external), str(crt))
        for path,port,_ in paths:
            t=threading.Thread(target=sink,args=(endpoint,count),daemon=True)
            t.start()
            with socket.create_connection((HOST,port),timeout=10) as c, c.makefile('rb') as r:
                c.sendall(b'x')
                assert r.read(1)==b'y'
                start=time.monotonic()
                for _ in range(count):
                    c.sendall(BLOCK)
                assert r.read(1)==b'z'
                mid=time.monotonic()
                for _ in range(count):
                    assert r.read(len(BLOCK))==BLOCK
                end=time.monotonic()
                c.sendall(b'q')
                bits=len(BLOCK)*count*8/1e6
                print(transport,size,path,'Mbps up/down',round(bits/(mid-start)),round(bits/(end-mid)),flush=True)
            t.join(timeout=2)


if __name__=='__main__':
    for proto,size in [('reality',0),('ws',0),('ws',16),('ws',32),('grpc',0)]:
        probe(*sys.argv[1:4],size,proto,int(sys.argv[4]))
