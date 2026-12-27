"""Use the release bridge verbatim except for lab endpoints and the UDP buffer trial."""
import asyncio
from pathlib import Path
import socket
import sys

repo = Path(__file__).resolve().parents[2] / 'core-routing'
sys.path.insert(0, str(repo))
import link_release

role, variant = sys.argv[1:]
body = (repo / 'ru6-ws.py').read_bytes()
if role == 'de':
    body = link_release.bridge(body)
code = body.decode().replace('2a14:a084:20ad::2', 'fd12::2').replace('193-233-250-22.sslip.io', 'lab.invalid')
scope = {'__name__': 'lab'}
exec(compile(code, 'ru6-ws.py', 'exec'), scope)
bridge = scope['bridge']


async def run(ws, udp):
    desired = {'b': 8, 'd': 2, 'q': 2, 'w': 2, 'n': 2}.get(variant)
    if desired:
        # Use the per-socket override only inside disposable runner namespaces.
        udp.setsockopt(socket.SOL_SOCKET, 33, desired << 19)  # Linux SO_RCVBUFFORCE
    size = udp.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
    print('UDP_BUFFER', role, variant, size, flush=True)
    if desired:
        assert size == desired << 20
    await bridge(ws, udp)


scope['bridge'] = run
if role == 'de':
    asyncio.run(scope['reconnect'](scope['client']))
else:
    web = scope['web']
    app = web.Application()
    app.router.add_get(scope['PATH'], scope['server'])
    web.run_app(app, host='127.0.0.1', port=19451, access_log=None)
