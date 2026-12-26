"""Synthetic LastOS workload. Use only on an isolated single-DB lab."""
import asyncio
from contextlib import contextmanager
import sys
from statistics import median
from uuid import uuid4

import node
from test import ru

MIB = 1024**2


@contextmanager
def timer():
    if sys.platform != "win32":
        yield
        return
    import ctypes
    winmm = ctypes.WinDLL("winmm")
    if winmm.timeBeginPeriod(1):
        raise RuntimeError("1 ms timer unavailable")
    try:
        yield
    finally:
        winmm.timeEndPeriod(1)


async def bench(de, remote, name):
    def policy(speed, quota=0, state="open"):
        node.change(de, "de", "set", name, "ru", speed, quota, state)

    async def send(down, up=0, **kwargs):
        before = node.run(de, "de", "show", name)
        result = await node.transfer(remote, "ru", name, down, up, **kwargs)
        after = node.run(de, "de", "show", name)
        assert after["downloaded"] - before["downloaded"] == result["down"]
        assert after["uploaded"] - before["uploaded"] == result["up"]
        return result

    policy(1000)
    await send(131072)
    for rtt in (0, 40, 80):
        for window in (131072, MIB):
            samples = []
            for _ in range(3):
                result = await send(2*MIB, window=window, rtt_ms=rtt)
                assert result["down"] == 2*MIB and result["calls"] == 2*MIB//window
                samples.append(result["seconds"])
            print("RTT", rtt, "window", window, "calls", result["calls"],
                  "median_ms", round(median(samples)*1000, 2),
                  "Mbps", round(16*MIB/median(samples)/1e6, 2), flush=True)

    policy(20)
    for count in (1, 8, 32):
        result = await send(2*MIB, streams=count)
        print("QoS 20 Mbps streams", count, result, flush=True)
        assert result["down"] == 2*MIB and result["mbps"] <= 20.5
    result = await send(MIB, MIB, streams=8)
    print("QoS duplex", result)
    assert result["down"] == result["up"] == MIB and result["mbps"] <= 41

    row = node.run(de, "de", "show", name)
    policy(100, row["downloaded"] + row["uploaded"] + 1234567)
    result = await send(2*MIB, MIB, streams=8)
    assert result["down"] + result["up"] == 1234567
    assert (await send(1))["down"] == 0
    policy(100, state="blocked")
    assert (await send(MIB))["down"] == 0
    policy(20)
    before = node.run(de, "de", "show", name)["downloaded"]
    task = asyncio.create_task(send(2*MIB, streams=8))
    while node.run(de, "de", "show", name)["downloaded"] == before:
        if task.done():
            raise AssertionError("Missing first grant")
        await asyncio.sleep(.005)
    policy(20, state="blocked")
    partial = await task
    assert partial["down"] == MIB and partial["calls"] == 2
    print("Quota tail, ledger, block between grants OK")


if __name__ == "__main__":
    nick = "wan" + uuid4().hex[:12]
    with timer(), node.connect() as de, ru() as remote:
        try:
            asyncio.run(bench(de, remote, nick))
        finally:
            with de.transaction():
                for table in ("route", "lastvn.traffic", "lastvn.subscriptions",
                              "lastvn.limits", "lastvn.identities"):
                    de.execute(f"DELETE FROM {table} WHERE name=%s", (nick,))
                de.execute("NOTIFY lastos_change")
