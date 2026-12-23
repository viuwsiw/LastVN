"""Loopback HTTP test of the nginx boundary with a private Unix socket."""
import http.client
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch

import portal as a
import network_quality as net


def test(path, nginx):
    a.DATA=path
    a.init()
    with a.connect() as db:
        db.execute("INSERT INTO users(name) VALUES('fixture')")
        _,key=a.session(db,'fixture')
    headers={'Origin':'https://lastvn.ru','User-Agent':'Fixture','X-Real-IP':'127.0.0.1'}
    proof=a.risk.bind(db,key,headers)
    db.close()
    headers.update({'Cookie':f'{a.COOKIE}={key}; {a.risk.COOKIE}={proof}'})
    sock=str(path/'portal.sock')
    with socket.socket() as s:
        s.bind(('127.0.0.1',0))
        port=s.getsockname()[1]
    location=Path('network-test.nginx').read_text().replace('/run/lastvn-portal/http.sock',sock)
    config=f"""pid {path}/ng.pid;
error_log stderr crit;
events {{}}
http {{
access_log off;
client_body_temp_path body;
proxy_temp_path proxy;
fastcgi_temp_path fcgi;
uwsgi_temp_path uwsgi;
scgi_temp_path scgi;
server {{
listen 127.0.0.1:{port};
{location}
location = /account/ {{client_max_body_size 4k; proxy_pass http://unix:{sock}:;}}
}}
}}"""
    (path/'nginx.conf').write_text(config)
    def request(mode,body=b'',expected=200,**extra):
        probe=mode!='account'
        url='/network-test/' if probe else '/account/'
        h={'Content-Type':'application/octet-stream' if probe else 'application/json',
           'X-Measure':mode,**headers,**extra}
        conn=http.client.HTTPConnection('127.0.0.1',port,timeout=4)
        conn.request('POST',url,body,headers=h)
        reply=conn.getresponse()
        result=reply.read()
        conn.close()
        assert reply.status==expected,(reply.status,expected,mode,result[:100])
        return result
    with a.Server(sock,a.Handler) as server:
        threading.Thread(target=server.serve_forever,daemon=True).start()
        proc=subprocess.Popen([nginx,'-p',str(path)+'/', '-c','nginx.conf','-g','daemon off;','-e','stderr'])
        try:
            for _ in range(50):
                if (path/'ng.pid').exists():break
                time.sleep(.04)
            assert proc.poll() is None
            request('account',bytes(4097),413)
            request('up',bytes(net.UPLOAD),403)
            grant=json.loads(request('account',b'{"op":"net_start"}'))['grant']
            headers['X-Grant']=grant
            request('down',expected=403,Origin='https://invalid.test')
            request('down',expected=403,Cookie='')
            request('up',bytes(net.UPLOAD+1),413)
            assert request('ping')==b'OK'
            assert request('up',bytes(net.UPLOAD))==b'OK'
            assert len(request('down'))==len(net.DOWNLOAD)
            print('NETWORK_NGINX_OK')
        finally:
            proc.terminate()
            proc.wait(timeout=5)
            server.shutdown()


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as work, patch.object(a.delivery,'source',return_value=None):
        test(Path(work),sys.argv[1])
