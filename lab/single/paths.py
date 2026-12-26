"""Local TCP paths with one DE meter and zero or more transparent relay hops."""
import asyncio
import time
from uuid import uuid4

import node
from bench import timer, MIB

SIZE = MIB // 2
ROUTES = {"direct": (0, 0), "via_ru": (1, 0), "split": (0, 1), "via_ru_split": (1, 1)}


async def wire():
    accepted = asyncio.Queue()
    listener = await asyncio.start_server(
        lambda r, w: accepted.put_nowait((r, w)), "127.0.0.1", 0)
    try:
        port = listener.sockets[0].getsockname()[1]
        left = await asyncio.open_connection("127.0.0.1", port)
        right = await accepted.get()
        return left, right
    finally:
        listener.close()


async def relay(reader, writer):
    while chunk := await reader.read(65536):
        writer.write(chunk)
        await writer.drain()
    writer.write_eof()


async def stream(meter, route, upload, count):
    before, after = ROUTES[route]
    if not upload:
        before, after = after, before
    links = [await wire() for _ in range(before + after + 2)]
    payload = bytes([1 + before + 2*after + 4*upload]) * count

    async def hop(i):
        reader, writer = links[i][1][0], links[i+1][0][1]
        if i != before:
            await relay(reader, writer)
        elif upload:
            await meter.upload(reader, writer, [0])
        else:
            clean = await meter.download(reader, writer)
            assert clean
            writer.write_eof()

    try:
        sender = links[0][0][1]
        sender.write(payload)
        sender.write_eof()
        received, *_ = await asyncio.gather(links[-1][1][0].read(),
                                            *(hop(i) for i in range(len(links)-1)))
        assert received == payload
        return len(received)
    finally:
        for link in links:
            for _, writer in link:
                writer.close()


async def test(db, name):
    total = 0
    quota = 8 * SIZE
    node.change(db, "de", "set", name, "de", 20, 2*quota, "open")
    meter = node.GrantedMeter(name, 20)
    for routes in [*[(r,) for r in ROUTES], tuple(ROUTES)]:
        grants = [db.execute("SELECT * FROM reserve('de',%s,%s,%s)",
                             (name, SIZE, SIZE)).fetchone() for _ in routes]
        assert all(g and g["rate"] == 20 for g in grants)
        start = time.perf_counter()
        sizes = await asyncio.gather(*(stream(meter, route, up, grant[key])
            for route, grant in zip(routes, grants)
            for up, key in enumerate(("down", "up"))))
        elapsed = time.perf_counter() - start
        expected = len(routes) * SIZE
        total += expected
        row = node.run(db, "de", "show", name)
        assert sum(sizes[::2]) == sum(sizes[1::2]) == expected
        assert row["downloaded"] == meter.used == total
        assert row["uploaded"] == meter.uploaded == total
        speed = expected*8/elapsed/1e6
        print("+".join(routes), "Mbps per direction", round(speed, 2), "bytes each", expected)
        assert speed < 20.5
    assert total == quota
    extra = db.execute("SELECT * FROM reserve('de',%s,1,1)", (name,)).fetchone()
    assert not extra
    print("TCP_PAYLOAD_OK SINGLE_DEBIT_OK QUOTA_STOP_OK")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O")
    nick = "paths" + uuid4().hex[:12]
    with timer(), node.connect() as db:
        try:
            asyncio.run(asyncio.wait_for(test(db, nick), 30))
        finally:
            with db.transaction():
                for table in ("route", "lastvn.traffic", "lastvn.subscriptions",
                              "lastvn.limits", "lastvn.identities"):
                    db.execute(f"DELETE FROM {table} WHERE name=%s", (nick,))
                db.execute("NOTIFY lastos_change")
