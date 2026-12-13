"""Loopback-only HTTPS transition with a disposable CA and stub account backend."""
import http.server
from pathlib import Path
import socket
import socketserver
import subprocess as sp
import sys
import tempfile
import threading
import time
import domain as d
import install


def port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0))
        return sock.getsockname()[1]


class Account(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def do_POST(self):
        assert self.headers['Origin']=='https://'+d.OLD
        assert self.headers['X-Real-IP']=='127.0.0.1'
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"screen":"login"}')


def test(path,nginx,haproxy):
    web,old,public=port(),port(),port()
    (path/'logs').mkdir()
    (path/'index.html').write_text('<button id="enter">Login</button>')
    cert,key=path/'fullchain.pem',path/'privkey.pem'
    sp.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=lastvn.ru',
            '-addext','subjectAltName=DNS:lastvn.ru,DNS:'+d.OLD,'-out',cert,'-keyout',key],check=True,stderr=sp.DEVNULL)
    legacy='''server {
    listen 127.0.0.1:%d ssl;
    server_name %s;
    ssl_certificate %s;
    ssl_certificate_key %s;
    location ^~ /sub/ { return 200 "profile"; }
%s
}'''%(old,d.OLD,cert,key,install.API)
    new=d.redirect(legacy)
    assert new==d.redirect(new)
    text=(d.TLS+new).replace('29444',str(web)).replace(str(d.CERT),str(path)).replace('/opt/lastvn-portal',str(path)).replace('/run/lastvn-portal',str(path))
    (path/'nginx.conf').write_text('events {} http { '+text+' }')
    cfg=d.front(Path('front.cfg').read_text())
    assert d.front(cfg)==cfg
    (path/'ha.cfg').write_text(cfg.replace('[::]:443 v4v6','127.0.0.1:'+str(public)).replace(':19443',':'+str(old)).replace(':29444',':'+str(web)).replace('24000','128'))
    with socketserver.UnixStreamServer(str(path/'http.sock'),Account) as api:
        threading.Thread(target=api.serve_forever,daemon=True).start()
        proc=sp.Popen([nginx,'-p',str(path)+'/', '-c',path/'nginx.conf','-g','daemon off;'])
        ha=sp.Popen([haproxy,'-db','-f',path/'ha.cfg'])
        try:
            time.sleep(.8)
            def get(host,route,*args):
                return sp.check_output(['curl','-sS','--noproxy','*','--max-time','4','--cacert',cert,
                  '--resolve',f'{host}:{public}:127.0.0.1',*args,f'https://{host}:{public}'+route])
            assert b'id="enter"' in get(d.DOMAIN,'/')
            assert get(d.OLD,'/?a=b','-w','%{redirect_url}','-o','/dev/null')==b'https://lastvn.ru/?a=b'
            assert get(d.OLD,'/sub/fixture')==b'profile'
            assert b'login' in get(d.DOMAIN,'/account/','-H','Origin: https://lastvn.ru','-d','{}')
            assert get(d.DOMAIN,'/account/','-H','Origin: https://other.test','-d','{}','-w','%{http_code}','-o','/dev/null')==b'403'
            print('DOMAIN_TEST_OK')
        finally:
            ha.terminate()
            proc.terminate()
            ha.wait()
            proc.wait()
            api.shutdown()


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as name:
        test(Path(name),*sys.argv[1:])
