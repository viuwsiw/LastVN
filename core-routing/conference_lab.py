"""Loopback-only media fixtures. All domain names are labels, never resolved."""
import asyncio as a
from copy import deepcopy
import math
import os
import statistics
import struct
import time
import stream_lab as lab

HOST=lab.HOST
CALLS=['telemost.yandex.ru']*3+['zoom.us']*3
DOMAINS=['domain:'+d for d in ('telemost.yandex.ru','zoom.us','facetime.apple.com','telegram.org')]
CHECKS={'m.zoom.us':1,'facetime.apple.com':1,'telegram.org':1,
        'zoom.us.invalid':0,'notzoom.us':0,'192.0.2.5':0,'other.test':0}
PPS=300
SIZE=1000


class Sink(a.DatagramProtocol):
    def __init__(self,route):
        self.route=route

    def connection_made(self,t):
        self.t=t

    def datagram_received(self,b,addr):
        # Reflect only local SOCKS datagrams, recording the actual server inbound.
        if len(b)>=12 and addr[0]==HOST and b[:3]==bytes(3):
            self.t.sendto(b[:-1]+bytes([self.route]),addr)


async def associate(reader,writer,route):
    t,_=await a.get_running_loop().create_datagram_endpoint(lambda:Sink(route),local_addr=(HOST,0))
    try:
        writer.write(bytes([5,0,0,1,127,0,0,1])+struct.pack('!H',t.get_extra_info('sockname')[1]))
        await reader.read()
    finally:
        t.close()


def configure(root,client,server,ws,keys,app,udp_sink):
    port=lab.port()
    cfg=lab.config(root,'hysteria',[port],0,app,port,0,keys)
    hy=cfg['inbounds'][1]
    hy['tag']='media'
    server['inbounds'].append(hy)
    sink=deepcopy(server['outbounds'][0])
    sink['tag']='media-sink'
    sink['settings']['port']=udp_sink
    server['outbounds'].append(sink)
    server['routing']=dict(rules=[dict(inboundTag=['media'],outboundTag='media-sink')])
    for name,template in [('call-ws',ws),('call-quic',cfg)]:
        out=deepcopy(template['outbounds'][1])
        out['tag']=name
        if name=='call-ws':
            out['settings']['id']=template['inbounds'][1]['settings']['clients'][0]['id']
        client['outbounds'].append(out)
    endpoints={}
    for hybrid in (False,True):
        for i,domain in enumerate(CALLS+list(CHECKS)):
            tag=f'call-{hybrid}-{i}'
            port=lab.port()
            endpoints[hybrid,i]=port
            client['inbounds'].append(dict(tag=tag,listen=HOST,port=port,protocol='dokodemo-door',
                   settings=dict(address=domain,network='udp',port=443)))
            rules=client['routing']['rules']
            if hybrid:
                rules.append(dict(inboundTag=[tag],network='udp',domain=DOMAINS,outboundTag='call-quic'))
            rules.append(dict(inboundTag=[tag],outboundTag='call-ws'))
    return endpoints


class Media(a.DatagramProtocol):
    def __init__(self):
        self.arrivals={}
        self.routes=set()
        self.token=os.urandom(8)

    def datagram_received(self,data,addr):
        if len(data)==SIZE and data[:8]==self.token:
            seq=struct.unpack_from('!I',data,8)[0]
            self.routes.add(data[-1])
            self.arrivals.setdefault(seq,time.monotonic())

    def packet(self,n):
        return self.token+struct.pack('!I',n)+bytes(SIZE-13)+b'X'


async def channel(port):
    return await a.get_running_loop().create_datagram_endpoint(Media,remote_addr=(HOST,port))


async def verify(port,route):
    t,rx=await channel(port)
    try:
        for i in range(25):
            t.sendto(rx.packet(i))
            await a.sleep(.08)
            if rx.routes:
                if rx.routes!={route}:
                    raise ValueError('wrong transport')
                return
        raise TimeoutError('no media reply')
    finally:
        t.close()


async def call(port,i,hybrid,start,seconds):
    t,rx=await channel(port)
    try:
        # Ten datagrams per video frame, 30 fps. Include scheduling delays.
        for frame in range(seconds*30):
            await a.sleep(max(0,start+frame/30-time.monotonic()))
            for k in range(10):
                t.sendto(rx.packet(frame*10+k))
        await a.sleep(.5)
    finally:
        t.close()
    if rx.routes!={int(hybrid)}:
        raise ValueError('media route mismatch')
    budget=30 if i<3 else 80
    useful=[0]*seconds
    times=[]
    for n,at in sorted(rx.arrivals.items()):
        rtt=(at-start-(n//10)/30)*1000
        times.append(rtt)
        if rtt+budget<=200:
            useful[n//PPS]+=1
    return dict(device=i,domain=CALLS[i],assumed_rtt=budget,
                missing=PPS*seconds-len(times),late=len(times)-sum(useful),
                good_mbps=[n*SIZE*8/1e6 for n in useful],
                jitter_ms=statistics.mean(abs(b-a) for a,b in zip(times,times[1:])),
                p95_ms=sorted(times)[math.ceil(.95*len(times))-1])
