from pathlib import Path
import base64, os, re, socket, ssl, time
def verify(name,port,upstream):
    cfg=Path('/etc/nginx/conf.d/lastvn-'+name+'.conf').read_text()
    host,=re.findall(r'server_name\s+([a-z0-9.-]+);',cfg)
    path,=[p for p,body in re.findall(r'location\s+=\s+(\S+)\s*\{([^{}]*)\}',cfg)
           if 'Upgrade' in body and f':{upstream};' in body]
    assert re.fullmatch(r'/[A-Za-z0-9/_.-]+',path)
    ctx=ssl.create_default_context()
    t=time.monotonic()
    with socket.create_connection(('127.0.0.1',port),timeout=3) as sock:
        with ctx.wrap_socket(sock,server_hostname=host) as s:
            key=base64.b64encode(os.urandom(16)).decode()
            s.sendall((f'GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                       f'Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n').encode())
            reply=s.recv(2048).split(b'\r\n')[0]
            print(name,reply[:12],round(1000*(time.monotonic()-t),2),'ms')
            assert reply.startswith(b'HTTP/1.1 101 ')
            s.sendall(b'\x88\x80'+os.urandom(4))
for args in [('direct-ws',19450,19449),('ws',19443,16201)]:
    try:
        verify(*args)
    except Exception as e:
        print(args[0],type(e).__name__)
        raise SystemExit(1)
