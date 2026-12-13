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
