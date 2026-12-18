import unittest
from fair_patch import patch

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
            changed = [b for a,b in zip(before.splitlines(),after.splitlines()) if a!=b]
            self.assertEqual(len(changed),1)
            self.assertIn('reader.read(min(',changed[0])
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
