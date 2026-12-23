"""Loopback only. Exercise stream transports under synthetic path impairments."""
import argparse
import asyncio as aio
from contextlib import ExitStack
import json
import os
from pathlib import Path
import runpy
import secrets
import socket
import struct
import subprocess as sp
import tempfile
import time
import uuid

HOST='127.0.0.1'
NAME='fixture.test'
PROFILES=('raw','vision','ws','grpc','xhttp','de-ru','ru-de','trojan','hysteria','gaming')
QUIC=('hysteria','gaming')
SIZE=1024*1024
DATA=os.urandom(SIZE)


def port():
    with socket.socket() as s:
        s.bind((HOST,0))
        return s.getsockname()[1]


async def origin(reader,writer):
    try:
        # Terminal SOCKS fixture. Never forward a connection.
        version,n=await reader.readexactly(2)
        if version!=5 or 0 not in await reader.readexactly(n):
            return
        writer.write(b'\x05\x00')
        if await reader.readexactly(10)!=bytes([5,1,0,1,192,0,2,1,1,187]):
            return
        writer.write(bytes([5,0,0,1,127,0,0,1,1,187]))
        mode=await reader.readexactly(1)
        if mode==b'U':
            if await reader.readexactly(SIZE)!=DATA:
                return
            writer.write(b'OK')
        elif mode==b'D':
            writer.write(DATA)
        elif mode==b'P':
            writer.write(b'OK')
        await writer.drain()
        await reader.read()
    except (OSError,aio.IncompleteReadError):
        pass
    finally:
        writer.close()


class PathModel:
    """Apply the shared queue to the outer transport, never inspect payloads."""
    def __init__(self,mode):
        self.mode=mode
        self.bytes=[0,0]
        self.legs=[[0,0],[0,0]]
        self.next=0
        self.faults=0

    def delay(self,n,direction):
        self.bytes[direction]+=n
        if self.mode!='queue':
            return 0
        if direction:
            return .001
        now=time.monotonic()
        self.next=max(self.next,now)+n/1500000
        return self.next-now+.001

    async def relay(self,reader,writer,target,leg):
        other,peer=await aio.open_connection(HOST,target)
        async def copy(src,dst,direction):
            while block:=await src.read(65536):
                self.legs[leg][direction]+=len(block)
                delay=self.delay(len(block),direction)
                if self.mode=='queue' and leg==1:
                    delay+=.003
                if self.mode=='reset' and self.bytes[0]>131072:
                    self.faults+=1
                    for w in (writer,peer):
                        w.get_extra_info('socket').setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack('ii',1,0))
                        w.transport.abort()
                    return
                if delay:
                    await aio.sleep(delay)
                dst.write(block)
                await dst.drain()
            if dst.can_write_eof():
                dst.write_eof()
        jobs=[aio.create_task(copy(reader,peer,0)),aio.create_task(copy(other,writer,1))]
        try:
            await aio.gather(*jobs)
        except OSError:
            pass
        finally:
            for job in jobs:
                job.cancel()
            peer.close()
            writer.close()
            await aio.gather(*jobs,return_exceptions=True)


class Datagram(aio.DatagramProtocol):
    def __init__(self,path,target):
        self.path,self.target,self.client=path,(HOST,target),None

    def connection_made(self,transport):
        self.transport=transport

    def datagram_received(self,data,addr):
        back=addr==self.target
        if not back:
            self.client=addr
        delay=self.path.delay(len(data),int(back))
        if self.path.mode=='drop':
            self.path.faults+=1
            return
        dest=self.client if back else self.target
        if dest:
            aio.get_running_loop().call_later(delay,self.send,data,dest)

    def send(self,data,dest):
        if not self.transport.is_closing():
            self.transport.sendto(data,dest)


def config(root,profile,front,web,app,server,entry,keys):
    uid=str(uuid.uuid4())
    password=secrets.token_hex(16)
    inbound=dict(protocol='vless',settings=dict(decryption='none',clients=[dict(id=uid)]))
    outbound=dict(protocol='vless',settings=dict(address=HOST,port=front[0],id=uid,encryption='none'))
    kind={'de-ru':'xhttp','ru-de':'xhttp','vision':'raw','trojan':'raw','gaming':'hysteria'}.get(profile,profile)
    a,b=dict(network=kind),dict(network=kind)
    if profile in ('raw','vision','xhttp','de-ru','ru-de'):
        sid=secrets.token_hex(8)
        a.update(security='reality',realitySettings=dict(target=f'{HOST}:{web}',serverNames=[NAME],
                 privateKey=keys[0],shortIds=[sid]))
        b.update(security='reality',realitySettings=dict(serverName=NAME,password=keys[1],shortId=sid,fingerprint='chrome'))
        if profile=='vision':
            inbound['settings']['clients'][0]['flow']=outbound['settings']['flow']='xtls-rprx-vision'
        if kind=='xhttp':
            a['xhttpSettings']=dict(path='/test')
            b['xhttpSettings']=dict(path='/test',mode='packet-up')
            if len(front)>1:
                b['xhttpSettings']['downloadSettings']=dict(address=HOST,port=front[1],network=kind,
                    security='reality',realitySettings=b['realitySettings'],xhttpSettings=dict(path='/test'))
    else:
        alpn='h3' if profile in QUIC else 'http/1.1' if profile=='ws' else 'h2'
        b.update(security='tls',tlsSettings=dict(serverName=NAME,alpn=[alpn],certificates=[dict(usage='verify',certificateFile=str(root/'cert.pem'))]))
        if profile in ('grpc','ws'):
            a[kind+'Settings']=b[kind+'Settings']=dict(path='/test') if profile=='ws' else dict(serviceName='test')
        else:
            a.update(security='tls',tlsSettings=dict(alpn=[alpn],certificates=[
                dict(certificateFile=str(root/'cert.pem'),keyFile=str(root/'key.pem'))]))
            if profile=='trojan':
                inbound=dict(protocol='trojan',settings=dict(clients=[dict(password=password)]))
                outbound=dict(protocol='trojan',settings=dict(address=HOST,port=front[0],password=password))
            else:
                a['hysteriaSettings']=b['hysteriaSettings']=dict(version=2,auth=password)
                if profile=='gaming':
                    inbound=dict(protocol='hysteria',settings=dict(version=2,clients=[dict(auth=password)]))
                    outbound=dict(protocol='hysteria',settings=dict(address=HOST,port=front[0],version=2))
                    a['hysteriaSettings']=dict(version=2)
    return dict(log=dict(loglevel='warning'),inbounds=[
        dict(tag='client',listen=HOST,port=entry,protocol='dokodemo-door',settings=dict(address='192.0.2.1',port=443,network='tcp')),
        dict(tag='server',listen=HOST,port=server,streamSettings=a,**inbound)],
        outbounds=[dict(tag='deny',protocol='blackhole'),dict(tag='transport',streamSettings=b,**outbound),
                   dict(tag='sink',protocol='socks',settings=dict(address=HOST,port=app))],
        routing=dict(rules=[dict(inboundTag=['client'],outboundTag='transport'),
                            dict(inboundTag=['server'],outboundTag='sink')]))


def start(stack,cmd,root):
    output=stack.enter_context((root/'log').open('ab'))
    proc=sp.Popen(cmd,stdout=output,stderr=output,env=dict(os.environ,SSL_CERT_FILE=str(root/'cert.pem')))
    stack.callback(proc.wait,5)
    stack.callback(proc.terminate)
    return proc


async def request(entry,mode):
    t=time.monotonic()
    reader,writer=await aio.open_connection(HOST,entry)
    try:
        writer.write(mode)
        if mode==b'U':
            writer.write(DATA)
        await writer.drain()
        expected=DATA if mode==b'D' else b'OK'
        if await reader.readexactly(len(expected))!=expected:
            raise ValueError('payload mismatch')
        return round((time.monotonic()-t)*1000,1)
    finally:
        writer.close()


def nginx_config(root,web,server):
    site=f"""server {{
        listen {HOST}:{web} ssl;
        server_name {NAME};
        ssl_certificate cert.pem;
        ssl_certificate_key key.pem;
        ssl_protocols TLSv1.2 TLSv1.3;
        location / {{ return 200 "fixture"; }}
    }}"""
    generate=runpy.run_path(str(Path(__file__).resolve().parents[1]/'lastos-subscriptions.py'))['nginx_transports']
    site=generate(site,dict(path='/test',grpc='test')).replace(':16201;',f':{server};').replace(':16202;',f':{server};')
    (root/'ng.conf').write_text('daemon off; master_process off; pid logs/test.pid; events {} http { access_log off; client_body_temp_path body; proxy_temp_path proxy; fastcgi_temp_path fastcgi; uwsgi_temp_path uwsgi; scgi_temp_path scgi; '+site+' }')


async def case(root,args,keys,profile,mode,app):
    web,server,entry=port(),port(),port()
    model=PathModel(mode)
    with ExitStack() as stack:
        target=web if profile in ('ws','grpc') else server
        fronts=[]
        for _ in range(2 if profile in ('de-ru','ru-de') else 1):
            if profile in QUIC:
                listener,_=await aio.get_running_loop().create_datagram_endpoint(
                    lambda:Datagram(model,target),local_addr=(HOST,0))
                fronts.append(listener.get_extra_info('sockname')[1])
            else:
                listener=await aio.start_server(lambda r,w,leg=len(fronts):model.relay(r,w,target,leg),HOST,0)
                fronts.append(listener.sockets[0].getsockname()[1])
            stack.callback(listener.close)
        if profile=='ru-de':
            fronts.reverse()
        nginx_config(root,web,server)
        cfg=config(root,profile,fronts,web,app,server,entry,keys)
        (root/'x.json').write_text(json.dumps(cfg))
        ng=start(stack,[args.nginx,'-p',str(root)+'/', '-c','ng.conf'],root)
        x=start(stack,[args.xray,'run','-c',str(root/'x.json')],root)
        await aio.sleep(.25)
        if ng.poll() is not None or x.poll() is not None:
            raise RuntimeError('startup')
        fault=mode in ('drop','reset')
        try:
            async with aio.timeout(3 if mode=="drop" else 14):
                cold=await request(entry,b'P')
                idle=await request(entry,b'P')
                async with aio.TaskGroup() as group:
                    up=group.create_task(request(entry,b'U'))
                    down=group.create_task(request(entry,b'D'))
                    await aio.sleep(.005)
                    ping=group.create_task(request(entry,b'P'))
        except (OSError,aio.IncompleteReadError,TimeoutError,ExceptionGroup) as exc:
            if isinstance(exc,ExceptionGroup) and exc.subgroup(ValueError):
                raise
            if not fault or not model.faults:
                raise
            return dict(interrupted=True,events=model.faults)
        if fault or min(model.bytes)<SIZE:
            raise RuntimeError('unexpected path')
        if len(fronts)==2:
            leg=int(profile=='ru-de')
            if min(model.legs[leg][0],model.legs[1-leg][1])<SIZE:
                raise RuntimeError('split leg mismatch')
        return dict(cold_ms=cold,idle_ms=idle,probe_ms=ping.result(),up_ms=up.result(),down_ms=down.result())


async def main(args):
    failed=[]
    def on_error(loop,ctx):
        failed.append(('loop',ctx.get('message','error')[:45]))
        loop.default_exception_handler(ctx)
    aio.get_running_loop().set_exception_handler(on_error)
    with tempfile.TemporaryDirectory() as name:
        root=Path(name)
        (root/'logs').mkdir()
        sp.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN='+NAME,
                '-addext','subjectAltName=DNS:'+NAME,'-keyout',root/'key.pem','-out',root/'cert.pem'],
                check=True,stderr=sp.DEVNULL)
        keys=[line.split(': ')[1] for line in sp.check_output([args.xray,'x25519'],text=True).splitlines()[:2]]
        async with await aio.start_server(origin,HOST,0) as service:
            for profile in args.profiles or PROFILES:
                for mode in (['clean'] if args.clean else ['clean','queue','drop' if profile in QUIC else 'reset']):
                    (root/'log').write_text('')
                    try:
                        result=await case(root,args,keys,profile,mode,service.sockets[0].getsockname()[1])
                        print(profile,mode,'OK',result,flush=True)
                    except Exception as exc:
                        print(profile,mode,'FAIL',type(exc).__name__,flush=True)
                        failed.append((profile,mode))
                        if args.debug:
                            print((root/'log').read_text()[-900:],flush=True)
    if failed:
        raise SystemExit(str(failed))


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('xray')
    parser.add_argument('nginx')
    parser.add_argument('profiles',nargs='*')
    parser.add_argument('--clean',action='store_true')
    parser.add_argument('--debug',action='store_true')
    aio.run(main(parser.parse_args()))
