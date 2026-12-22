"""Loopback WSS through an isolated nginx, synthetic masked frames, no VPS traffic."""
import asyncio
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import time
from aiohttp import web, ClientSession, WSMsgType


async def run(binary, seconds):
    async def sink(request):
        ws=web.WebSocketResponse(compress=False)
        await ws.prepare(request)
        total=0
        async for message in ws:
            if message.type==WSMsgType.BINARY:
                total+=len(message.data)
            else:
                await ws.send_str(str(total))
        return ws

    app=web.Application()
    app.router.add_get('/ws',sink)
    runner=web.AppRunner(app)
    await runner.setup()
    site=web.TCPSite(runner,'127.0.0.1',0)
    await site.start()
    port=runner.addresses[0][1]
    with tempfile.TemporaryDirectory() as folder:
        root=Path(folder)
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
            '-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1',
            '-keyout','key','-out','crt'],cwd=root,check=True,stderr=subprocess.DEVNULL)
        ctx=ssl.create_default_context(cafile=str(root/'crt'))
        for size in (16,64,64,16):
            import socket
            with socket.socket() as sock:
                sock.bind(('127.0.0.1',0))
                front=sock.getsockname()[1]
            (root/'nginx.conf').write_text(f"""
daemon off;
master_process off;
pid nginx.pid;
error_log stderr error;
events {{}}
http {{
 access_log off;
 client_body_temp_path body;
 proxy_temp_path proxy;
 fastcgi_temp_path fast;
 scgi_temp_path scgi;
 uwsgi_temp_path uwsgi;
 server {{
  listen 127.0.0.1:{front} ssl;
  ssl_certificate crt;
  ssl_certificate_key key;
  location = /ws {{
   proxy_pass http://127.0.0.1:{port};
   proxy_http_version 1.1;
   proxy_set_header Upgrade $http_upgrade;
   proxy_set_header Connection "upgrade";
   proxy_buffering off;
   proxy_buffer_size {size}k;
   proxy_buffers 4 {size}k;
  }}
 }}
}}""")
            proc=subprocess.Popen([binary,'-p',folder+'/', '-c','nginx.conf','-e','stderr'])
            try:
                await asyncio.sleep(.2)
                async with ClientSession() as session:
                    async with session.ws_connect(f'https://127.0.0.1:{front}/ws',ssl=ctx,compress=0) as ws:
                        def cpu():
                            fields=Path(f'/proc/{proc.pid}/stat').read_text().split()
                            return (int(fields[13])+int(fields[14]))/os.sysconf('SC_CLK_TCK')
                        start=time.monotonic()
                        before=cpu()
                        data=bytes(65536)
                        count=0
                        while time.monotonic()-start<seconds:
                            await ws.send_bytes(data)
                            count+=len(data)
                        await ws.send_str('total')
                        assert int(await ws.receive_str(timeout=5))==count
                        elapsed=time.monotonic()-start
                        print(size,'KiB',round(count*8e-6/elapsed),'Mbps',round((cpu()-before)*2**30/count,3),'nginx CPU s/GiB',flush=True)
            finally:
                proc.terminate()
                proc.wait(timeout=5)
    await runner.cleanup()


if __name__=='__main__':
    asyncio.run(run(sys.argv[1],int(sys.argv[2])))
