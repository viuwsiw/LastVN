"""Loopback A/B of Meter.upload, with an independent receiver and per-second samples."""
import asyncio
import time
import upload
import statistics
import sys
from pathlib import Path
from types import SimpleNamespace

def load_meter(tuned):
    source = (Path(__file__).resolve().parents[1]/'lastos-limits.py').read_bytes()
    namespace = {'__name__':'local_meter'}
    exec(compile(upload.patch(source) if tuned else source,'meter','exec'),namespace)
    return namespace['Meter']


async def trial(limit, seconds, count, block=131072):
    Meter = load_meter(block==262144)
    totals = [0]*count
    stats = []
    chunk = bytes(65536)
    stop = asyncio.Event()
    pauses = [0]*count

    async def sink(reader, writer):
        index = (await reader.readexactly(1))[0]
        while data := await reader.read(262144):
            totals[index] += len(data)
        writer.close()

    async def relay(reader, writer):
        index = len(stats)
        transport = reader._transport
        pause = transport.pause_reading
        def track():
            pauses[index] += 1
            pause()
        transport.pause_reading = track
        meter = SimpleNamespace(uploaded=0)
        stats.append(meter)
        reply, output = await asyncio.open_connection('127.0.0.1', end)
        output.write(bytes([index]))
        await Meter.upload(meter, reader, output, [0])
        await reply.read()
        output.close()
        writer.close()

    async def source():
        reply, writer = await asyncio.open_connection('127.0.0.1', middle)
        clock = asyncio.get_running_loop().time
        deadline = clock()
        while not stop.is_set():
            writer.write(chunk)
            await writer.drain()
            if '--paced' in sys.argv:
                deadline += len(chunk)*count/250_000_000
                await asyncio.sleep(max(0,deadline-clock()))
        writer.write_eof()
        await reply.read()
        writer.close()

    async with await asyncio.start_server(sink,'127.0.0.1',0) as downstream:
        end = downstream.sockets[0].getsockname()[1]
        async with await asyncio.start_server(relay,'127.0.0.1',0,limit=limit) as upstream:
            middle = upstream.sockets[0].getsockname()[1]
            tasks = [asyncio.create_task(source()) for _ in totals]
            await asyncio.sleep(.5)
            clock = asyncio.get_running_loop().time
            cpu = time.process_time()
            rates = []
            for _ in range(seconds):
                start, before = clock(), sum(totals)
                await asyncio.sleep(1)
                rates.append(round((sum(totals)-before)*8e-6/(clock()-start)))
            cpu = time.process_time()-cpu
            stop.set()
            await asyncio.wait_for(asyncio.gather(*tasks),10)
    assert len(stats)==count and all(x>0 for x in totals)
    assert totals == [m.uploaded for m in stats]
    print('limit',limit//1024,'block',block//1024,'streams',count,'Mbps median',statistics.median(rates),
          'cpu_s',round(cpu,3),'min',min(rates),'pauses/GiB',round(sum(pauses)*2**30/sum(totals)),'first',rates[0],'last',rates[-1],flush=True)


async def main():
    seconds = int(sys.argv[1]) if len(sys.argv)>1 else 30
    if '--blocks' in sys.argv:
        for block in (131072,262144,262144,131072):
            await trial(65536,seconds,4,block)
        return
    for limit in (65536,262144,131072,131072,262144,65536):
        await trial(limit,seconds,4)


if __name__ == '__main__':
    asyncio.run(main())
