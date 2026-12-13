"""Loopback HTTP/2 nginx + Xray test. No production config or external network."""
from contextlib import ExitStack
from pathlib import Path
import json
import runpy
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time
import uuid

HOST = '127.0.0.1'


def backend(listener):
    # Synthetic SOCKS destination. Consume and acknowledge each block.
    try:
        with listener.accept()[0] as c:
            c.settimeout(4)
            c.recv(c.recv(2,socket.MSG_WAITALL)[1],socket.MSG_WAITALL)
            c.sendall(bytes([5,0]))
            atyp = c.recv(4,socket.MSG_WAITALL)[3]
            c.recv(2+(c.recv(1)[0] if atyp==3 else 4),socket.MSG_WAITALL)
            c.sendall(bytes([5,0,0,1,127,0,0,1,1,187]))
            stream = c.makefile("rb")
            while len(stream.read(32768)) == 32768:
                c.sendall(b'y')
    except OSError:
        pass


def probe(nginx,xray,limit,fix):
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        (root/'logs').mkdir()
        def bind():
            s=stack.enter_context(socket.socket())
            s.bind((HOST,0))
            return s
        endpoint=bind()
        endpoint.listen()
        endpoint.settimeout(6)
        sockets=[bind() for _ in range(3)]
        client,web,server=[s.getsockname()[1] for s in sockets]
        template=runpy.run_path(str(Path(__file__).resolve().parents[1]/'lastos-subscriptions.py'))['nginx_transports']
        site=template(f'server {{\n    listen {HOST}:{web};\n    client_max_body_size {limit};\n    location / {{ return 404; }}\n}}',
                      dict(path='/ws',grpc='test')).replace(':16202;',f':{server};')
        if not fix:
            site=site.replace('        client_max_body_size 0;\n','')
        (root/'ng.conf').write_text('daemon off; master_process off; pid logs/test.pid; error_log logs/error.log; events {} http { access_log off; client_body_temp_path body; proxy_temp_path proxy; fastcgi_temp_path fastcgi; uwsgi_temp_path uwsgi; scgi_temp_path scgi; '+site+' }')
        stream=dict(network='grpc',grpcSettings=dict(serviceName='test'))
        uid=str(uuid.uuid4())
        cfg=dict(inbounds=[
            dict(tag='client',listen=HOST,port=client,protocol='dokodemo-door',settings=dict(address='192.0.2.1',port=443,network='tcp')),
            dict(tag='server',listen=HOST,port=server,protocol='vless',settings=dict(decryption='none',clients=[dict(id=uid)]),streamSettings=stream)],
            outbounds=[dict(tag='tunnel',protocol='vless',settings=dict(vnext=[dict(address=HOST,port=web,users=[dict(id=uid,encryption='none')])]),streamSettings=stream),
                       dict(tag='sink',protocol='socks',settings=dict(servers=[dict(address=HOST,port=endpoint.getsockname()[1])]))],
            routing=dict(rules=[dict(inboundTag=['server'],outboundTag='sink')]))
        (root/'x.json').write_text(json.dumps(cfg))
        for s in sockets:
            s.close()
        threading.Thread(target=backend,args=(endpoint,),daemon=True).start()
        for cmd in ([nginx,'-p',str(root)+'/', '-c','ng.conf'],[xray,'run','-c',str(root/'x.json')]):
            p=sp.Popen(cmd,stdout=sp.DEVNULL)
            stack.callback(p.wait)
            stack.callback(p.terminate)
            time.sleep(.2)
            if p.poll() is not None:
                raise RuntimeError('Test service failed')
        count=0
        with socket.create_connection((HOST,client),timeout=4) as c:
            try:
                for _ in range(96):
                    c.sendall(b'x'*32768)
                    if c.recv(1)!=b'y':
                        break
                    count+=1
            except OSError:
                pass
        logs=(root/'logs/error.log').read_text()
        rejected='too large' in logs
        print(limit, 'fixed' if fix else 'original',count*32,'KiB confirmed, body rejected:',rejected)
        if fix:
            assert count==96 and not rejected
        else:
            assert count<96 and rejected, logs[-400:]


if __name__=='__main__':
    for limit in ('4k','1m'):
        for fix in (False,True):
            probe(sys.argv[1],sys.argv[2],limit,fix)
