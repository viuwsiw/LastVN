"""Local nginx serving the actual release HTML and both managed locations."""
import os
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from http.client import HTTPConnection
from pathlib import Path
from .member_build import storefront
from .member_patch import nginx
from .test_member_patch import HTTPS

NGINX=os.getenv('TEST_NGINX') or shutil.which('nginx')


@unittest.skipUnless(NGINX,'nginx required')
class StaticRoutes(unittest.TestCase):
    def test_exact_pages(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            shop=storefront().encode()
            vpn=Path('index.html').read_bytes()
            (root/'shop.html').write_bytes(shop)
            (root/'index.html').write_bytes(vpn)
            with socket.socket() as sock:
                sock.bind(('127.0.0.1',0))
                port=sock.getsockname()[1]
            routes=nginx(HTTPS).split('    location = /shop {',1)[1].split('    location = /favicon.ico',1)[0]
            paths=' '.join(k+'_temp_path '+d+';' for k in ('client_body','proxy','fastcgi','uwsgi','scgi'))
            conf=f"""daemon off; error_log stderr; pid {d}/pid;
events {{}}
http {{ {paths} access_log off; server {{ listen 127.0.0.1:{port};
server_name lastvn.ru;
location = /shop {{ {routes}
}} }}"""
            (root/'ng.conf').write_text(conf.replace('/opt/lastvn-portal',d))
            proc=subprocess.Popen([NGINX,'-p',d,'-c',str(root/'ng.conf'),'-e','stderr'])
            try:
                for route,expected in [('/',shop),('/shop',shop),('/vpn',vpn)]:
                    conn=HTTPConnection('127.0.0.1',port,timeout=3)
                    for attempt in range(50):
                        try:
                            conn.connect()
                            break
                        except ConnectionRefusedError:
                            time.sleep(.02)
                    conn.request('GET',route,headers={'Host':'lastvn.ru'})
                    r=conn.getresponse()
                    body=r.read()
                    conn.close()
                    print(route,r.status,len(body))
                    self.assertEqual(r.status,200)
                    self.assertTrue(body==expected,route)
            finally:
                proc.terminate()
                proc.wait(timeout=4)
