"""Exercise the installed Xray with isolated loopback endpoints, without production profiles."""
import json
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from de_dual import configure


def test(binary,seconds):
    with ExitStack() as cleanup:
        def listener(family):
            sock=cleanup.enter_context(socket.socket(family))
            if family==socket.AF_INET6:
                sock.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
            sock.bind(('::1' if family==socket.AF_INET6 else '127.0.0.1',0))
            sock.listen()
            sock.settimeout(4)
            return sock
        a,b=listener(socket.AF_INET),listener(socket.AF_INET6)
        probe=listener(socket.AF_INET)
        port=probe.getsockname()[1]
        probe.close()
        cfg=dict(dns=dict(hosts={'dual.test':['::1','127.0.0.1'],'single.test':['::1']}),
                 inbounds=[dict(listen='127.0.0.1',port=port,protocol='socks',settings={})],
                 outbounds=[dict(tag='direct',protocol='freedom',settings=dict(targetStrategy='ForceIPv6v4',
                              finalRules=[dict(action='block',ip=['192.0.2.0/24'])])),
                            dict(tag='block',protocol='blackhole')])
        configure(cfg)
        assert cfg==configure(json.loads(json.dumps(cfg)))
        assert cfg['outbounds'][0]['settings']['finalRules'][0]['action']=='block'
        f=cleanup.enter_context(tempfile.NamedTemporaryFile(suffix='.json'))
        f.write(json.dumps(cfg).encode())
        f.flush()
        child=subprocess.Popen([binary,'run','-c',f.name],stdout=subprocess.DEVNULL)
        cleanup.callback(child.wait)
        cleanup.callback(child.terminate)
        pairs=[]
        for server,host in [(a,b'dual.test'),(b,b'single.test')]:
            for _ in range(50):
                try:
                    c=cleanup.enter_context(socket.create_connection(('127.0.0.1',port),timeout=4))
                    break
                except ConnectionRefusedError:
                    time.sleep(.05)
            else:
                raise RuntimeError('Test Xray did not start')
            c.sendall(bytes([5,1,0]))
            assert c.recv(2,socket.MSG_WAITALL)==bytes([5,0])
            c.sendall(bytes([5,1,0,3,len(host)])+host+server.getsockname()[1].to_bytes(2,'big'))
            head=c.recv(4,socket.MSG_WAITALL)
            assert head[:2]==bytes([5,0]),head
            c.recv(6 if head[3]==1 else 18,socket.MSG_WAITALL)
            c.sendall(b'x')
            peer=cleanup.enter_context(server.accept()[0])
            peer.settimeout(4)
            assert peer.recv(1)==b'x'
            pairs.append((c,peer))
        for i in range(seconds+1):
            for c,peer in pairs:
                peer.sendall(b'video')
                assert c.recv(5,socket.MSG_WAITALL)==b'video'
                c.sendall(b'ack')
                assert peer.recv(3,socket.MSG_WAITALL)==b'ack'
            if i<seconds:
                time.sleep(1)
        print('IPv4 fallback + concurrent IPv6 OK',seconds,'s')


if __name__=='__main__':
    test(sys.argv[1],int(sys.argv[2]))
