import unittest
from fair_patch import patch, SLICER
import textwrap

SOURCE = """class Meter:
    async def download(self, reader, writer):
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                return
            async with self.lock:
                if self.blocked or self.quota:
                    return
                if self.rate:
                    self.policy_changed.clear()
                self.used += len(chunk)
                self.custom_flush()
                writer.write(chunk)
    async def connection(self, tasks):
        await asyncio.wait([tasks[1]], timeout=120)
"""


class FairPatch(unittest.TestCase):
    def test_only_read_changes(self):
        for size in ('65536','262144 if not self.rate else 65536','65536 if self.rate else 262144','131072 if not self.rate or self.rate >= 37500000 else 65536'):
            before = SOURCE.replace('65536',size)
            after = patch(before)
            self.assertEqual(patch(after),after)
            stripped = after.replace(textwrap.indent(SLICER,' '*8),'')
            changed = [b for a,b in zip(before.splitlines(),stripped.splitlines()) if a!=b]
            self.assertEqual(len(changed),1)
            self.assertIn('_lv_read(min(',changed[0])
            self.assertIn('self.custom_flush()',after)

    def test_reject(self):
        for old,new in [('65536','custom()'),('65536','262144 if self.rate else custom()'),('self.lock','other'),('self.used','other'),
                        ('120','60'),('reader.read','reader.readexactly')]:
            self.assertRaises(ValueError,patch,SOURCE.replace(old,new))


    def test_duplex_legacy_bare_eof(self):
        # 919dc05 with the duplex installer: connection tracks upload progress,
        # but download still returns None on clean EOF.
        old = """class Meter:
    async def download(self, reader, writer):
        clock = asyncio.get_running_loop().time
        while True:
            chunk = await reader.read(131072 if not self.rate or self.rate >= 37500000 else 65536)
            if not chunk:
                return
            async with self.lock:
                while True:
                    if self.quota:
                        allowed = chunk[:max(0, self.quota - self.used)]
                    else:
                        allowed = chunk
                    if not allowed or self.blocked:
                        return
                    if not self.rate:
                        break
                    # Share one timeline across streams. Recover timer rounding
                    # but never accumulate more than 2 ms of idle credit.
                    now = clock()
                    start = self.next_send
                    if start < now - 0.002:
                        start = now
                    deadline = start + len(allowed) / self.rate
                    if deadline <= now:
                        self.next_send = deadline
                        break
                    self.policy_changed.clear()
                    try:
                        await asyncio.wait_for(self.policy_changed.wait(), deadline - now)
                    except asyncio.TimeoutError:
                        if self.policy_changed.is_set():
                            continue
                        self.next_send = deadline
                        break
                chunk = allowed
                self.used += len(chunk)
                if self.quota and self.used == self.quota:
                    flush_usage(self.db, (self,))
                writer.write(chunk)
            await writer.drain()
            if self.quota and self.used >= self.quota:
                return
    async def connection(self, tasks):
        await asyncio.wait([tasks[1]], timeout=120)
"""
        for eof in ('return', 'return True'):
            before = old.replace('if not chunk:\n                return', 'if not chunk:\n                ' + eof)
            after = patch(before)
            self.assertIn('pending = pending[len(chunk):]', after)
            self.assertEqual(patch(after), after)


class LiveRate(unittest.IsolatedAsyncioTestCase):
    async def test_deferred_read_keeps_order_and_accounting(self):
        import asyncio
        from types import SimpleNamespace
        payload = bytes(range(256)) * 1024
        for size in ('65536 if self.rate else 262144',
                     'min(262144, max(256, int(self.rate * 0.002))) if self.rate else 262144'):
            namespace = {}
            upgraded = patch(SOURCE.replace('65536',size))
            self.assertEqual(patch(upgraded), upgraded)
            exec(upgraded, namespace)
            meter = namespace['Meter']()
            meter.lock = asyncio.Lock()
            meter.policy_changed = asyncio.Event()
            meter.rate = meter.used = meter.quota = meter.blocked = 0
            meter.custom_flush = lambda: None
            chunks = []

            async def read(n):
                if chunks:
                    return b''
                self.assertEqual(n, len(payload))
                meter.rate = 1_000_000
                return payload

            await meter.download(SimpleNamespace(read=read), SimpleNamespace(write=chunks.append))
            self.assertLessEqual(max(map(len, chunks)), 2000)
            self.assertEqual(b''.join(chunks), payload)
            self.assertEqual(meter.used, len(payload))
