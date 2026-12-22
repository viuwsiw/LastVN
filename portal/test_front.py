"""Loopback TLS smoke test with disposable certificate and two fake backends."""
from pathlib import Path
import tempfile, subprocess, socket, ssl, threading, time, sys
from front import adapt

def listener():
    s=socket.socket()
    s.bind(('127.0.0.1',0))
    s.listen()
    return s

def reply(server,tag):
    conn,_=server.accept()
    with context.wrap_socket(conn,server_side=True) as tls:
        tls.sendall(tag)

config=dict(inbounds=[dict(protocol='vless',port=443,streamSettings=dict(security='reality',realitySettings=dict(serverNames=['other.test']))),dict(port=12345)])
assert [i['port'] for i in adapt(config)['inbounds']]==[29443,12345]
with tempfile.TemporaryDirectory() as d:
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-subj','/CN=localhost','-keyout',d+'/key','-out',d+'/crt'],stderr=subprocess.DEVNULL,check=True)
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(d+'/crt',d+'/key')
    web,other,front=[listener() for _ in range(3)]
    port=front.getsockname()[1]
    front.close()
    cfg=Path('front.cfg').read_text().replace('maxconn 24000','maxconn 128').replace('[::]:443 v4v6',f'127.0.0.1:{port}').replace(':19443',':'+str(web.getsockname()[1])).replace(':29443',':'+str(other.getsockname()[1]))
    Path(d+'/config').write_text(cfg)
    proxy=subprocess.Popen([sys.argv[1],'-db','-f',d+'/config'])
    try:
        time.sleep(.5)
        for source,name,tag in [(web,'92-243-74-67.sslip.io',b'web'),(other,'other.test',b'existing')]:
            threading.Thread(target=reply,args=(source,tag),daemon=True).start()
            client=ssl.create_default_context(cafile=d+'/crt')
            client.check_hostname=False
            with client.wrap_socket(socket.create_connection(('127.0.0.1',port),3),server_hostname=name) as sock:
                assert sock.recv(32)==tag
            source.close()
        print('FRONT_TLS_OK')
    finally:
        proxy.terminate()
        proxy.wait()
