"""Loopback SNI routing tests, including a ClientHello spanning TLS records."""
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from contextlib import ExitStack
from select import select

import domain, split_front


def hello(host, split):
    out = ssl.MemoryBIO()
    client = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(),out,server_hostname=host)
    try:
        client.do_handshake()
    except ssl.SSLWantReadError:
        pass
    raw = out.read()
    if not split:
        return raw
    pos = raw.index(host.encode())+3 if split==1 else 50
    return b''.join(raw[:3]+len(chunk).to_bytes(2,'big')+chunk for chunk in (raw[5:pos],raw[pos:]))


def test(binary, cfg, dedicated=False):
    with ExitStack() as stack, tempfile.TemporaryDirectory() as tmp:
        servers = {}
        for port in (29444,19443,29443,443):
            sock = stack.enter_context(socket.socket())
            sock.bind(('127.0.0.1',0))
            sock.listen()
            servers[sock] = port
            addr = '127.0.0.1:'+str(sock.getsockname()[1])
            cfg = cfg.replace('[::]:443 v4v6' if port==443 else '127.0.0.1:'+str(port),addr)
        front = sock.getsockname()
        del servers[sock]
        sock.close()
        path = Path(tmp)/'front.cfg'
        path.write_text(cfg.replace('maxconn 24000','maxconn 128'))
        proc = subprocess.Popen([binary,'-db','-f',path])
        try:
            time.sleep(.4)
            assert proc.poll() is None
            for host,expected in [('lastvn.ru',29444),('other.test',29443),('92-243-74-67.sslip.io',19443)]:
                if dedicated:
                    expected = 29444
                for split in (0,1,2):
                    data = hello(host,split)
                    with socket.create_connection(front,3) as client:
                        client.sendall(data[:12])
                        time.sleep(.04)
                        if split:
                            end = 5+int.from_bytes(data[3:5],"big")
                            client.sendall(data[12:end])
                            time.sleep(.08)
                            client.sendall(data[end:])
                        else:
                            client.sendall(data[12:])
                        ready,_,_ = select(list(servers),[],[],6)
                        assert ready
                        print(host,split,servers[ready[0]],flush=True)
                        with ready[0].accept()[0] as peer:
                            peer.settimeout(2)
                            assert servers[ready[0]] == expected
                            n = len(data)+(28 if expected==29444 else 0)
                            with peer.makefile('rb') as stream:
                                received = stream.read(n)
                            assert len(received)==n and received.endswith(data)
        finally:
            proc.terminate()
            proc.wait()


if __name__ == '__main__':
    test(sys.argv[1],split_front.render(domain.front(Path("front.cfg").read_text()),Path("split_hello.lua").resolve()))
