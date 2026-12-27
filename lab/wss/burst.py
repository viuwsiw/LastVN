"""Reuse the production 4 x 4 MiB short transfer including the TCP handshake."""
import asyncio
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'core-routing'))
import wss_mtu as m


async def serve():
    async def stream(r, w):
        try:
            m.check_mss(w, True)
            direction = await r.readexactly(1)
            assert direction in (b'U', b'D')
            await (m.receive if direction == b'U' else m.send)(r, w)
        finally:
            w.close()
    async with await asyncio.start_server(stream, sock=m.bind(m.RU, m.PORT)) as listener:
        await listener.serve_forever()


if sys.argv[1] == 'ru':
    asyncio.run(serve())
else:
    up, down = asyncio.run(m.measure(True))
    print('BURST', sys.argv[1], round(up, 1), round(down, 1))
