"""Regression cases for forward() when a policy changes during a read."""
import asyncio
import runpy
import sqlite3
import unittest
import subprocess
import de_meter_stage

import de_meter_audit as audit
import patch

source = patch.ROOT / "lastos-limits.py"
module = runpy.run_path(str(source))


class Sink:
    def __init__(self):
        self.data = bytearray()
        self.drains = 0

    def write(self, data):
        self.data.extend(data)

    async def drain(self):
        self.drains += 1
        await asyncio.sleep(0)


class Tests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.execute(module["UPLOAD_SCHEMA"])
        db.execute("CREATE TABLE usage(nick TEXT PRIMARY KEY,bytes INTEGER)")
        self.m = module["Meter"]("test",dict(mbps=0,quota=0),db)

    async def test_updates(self):
        for state, expected in ((dict(blocked=True,quota=0),0),(dict(quota=3),3)):
            self.m.apply(dict(mbps=0,quota=0))
            sink = Sink()
            async def read():
                await asyncio.sleep(0)
                self.m.apply(dict(mbps=0,**state))
                return b"abcdef"
            await self.m.forward(read, sink, None, None)
            self.assertEqual(len(sink.data), expected)
            self.assertEqual(self.m.used,expected)

    async def test_accounting(self):
        async def send(progress):
            chunks = iter([bytes(131072),bytes(131072),b""])
            async def read():
                return next(chunks)
            sink = Sink()
            self.assertTrue(await self.m.forward(read,sink,progress,None))
            self.assertEqual(len(sink.data),262144)
            self.assertEqual(sink.drains,2)
        progress = [0]
        await asyncio.gather(send(None),send(progress),send(None))
        self.assertEqual((self.m.used,self.m.uploaded,progress[0]),(524288,262144,262144))
        self.m.apply(dict(mbps=0,quota=786432))
        self.assertTrue(self.m.exhausted())

    def test_pg_candidate(self):
        old = subprocess.check_output(
            ["git", "show", "15b2463:lastos-limits.py"], cwd=patch.ROOT, text=True)
        deployed = patch.pg("lastos-limits",old)
        self.assertEqual(audit.identify(deployed),"DUPLEX_STANDARD")
        staged = de_meter_stage.candidate(deployed)
        # A forward-only rollout must never rewrite the installed listener.
        self.assertEqual(staged, deployed.replace(audit.method(deployed),audit.method(source.read_text())))
        # The isolated self-check uses SQLite without the PG outbox.
        patch.verify(source.read_text())
        self.assertIn('await listen_meter(',patch.pg("lastos-limits",source.read_text()))
        with self.assertRaises(ValueError):
            de_meter_stage.candidate(staged)
        with self.assertRaises(ValueError):
            de_meter_stage.candidate(deployed.replace("self.used += n","self.used += 1"))

    def test_audit(self):
        self.assertEqual(audit.identify(source.read_text()),"FAST_PATH")
        self.assertEqual(audit.identify("class Meter: pass"),"UNKNOWN")
        self.assertTrue(audit.identify(source.read_text().replace("self.used += n","self.used += 1")).startswith("CUSTOM_"))


if __name__ == "__main__":
    unittest.main()
