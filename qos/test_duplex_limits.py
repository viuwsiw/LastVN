import asyncio,runpy,sqlite3,unittest
from pathlib import Path
from unittest.mock import patch,AsyncMock
Meter=runpy.run_path(str(Path(__file__).resolve().parents[1]/'lastos-limits.py'))['Meter']

class Stream:
    def __init__(self,n=0):
        self.left=n
        self.sent=0
        self.closed=False
    async def read(self,n):
        n=min(n,self.left)
        self.left-=n
        return bytes(n)
    def write(self,data):self.sent+=len(data)
    async def drain(self):pass
    def write_eof(self):pass
    def close(self):self.closed=True
    async def wait_closed(self):pass

class Limits(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.db=sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        for t in ('usage','usage_upload'):
            self.db.execute(f'CREATE TABLE {t}(nick text primary key, bytes integer)')
        self.m=Meter('a',dict(quota=0,mbps=2),self.db)
    async def test_parallel(self):
        now=asyncio.get_running_loop().time
        start=now()
        await asyncio.gather(*(self.m.upload(Stream(25000),Stream(),[0]) for _ in range(2)))
        self.assertGreaterEqual(now()-start,.18)
        self.assertEqual(self.m.uploaded,50000)
    async def test_combined(self):
        m=self.m
        m.apply(dict(quota=20011,mbps=2))
        a,b=Stream(),Stream()
        await asyncio.gather(m.download(Stream(30000),a),m.upload(Stream(30000),b,[0]))
        self.assertEqual(a.sent+b.sent,20011)
        self.assertTrue(a.sent and b.sent)
        self.assertTrue(Meter('a',dict(quota=20011,mbps=0),self.db).exhausted())
        await m.upload(Stream(10),b,[0])
        self.assertEqual(a.sent+b.sent,20011)
        m.apply(dict(quota=0,mbps=0,reset_usage=True))
        await m.upload(Stream(100000),b,[0])
        self.assertEqual((m.uploaded,m.used),(100000,0))
    async def test_disconnect(self):
        self.m.apply(dict(quota=100,mbps=0))
        remote=Stream()
        with patch.object(asyncio,'open_connection',AsyncMock(return_value=(asyncio.StreamReader(),remote))):
            await asyncio.wait_for(self.m.connection(Stream(500),Stream()),1)
        self.assertEqual(remote.sent,100)
        self.assertTrue(remote.closed)
    async def test_live(self):
        self.m.apply(dict(quota=0,mbps=1))
        task=asyncio.create_task(self.m.upload(Stream(300000),Stream(),[0]))
        await asyncio.sleep(.03)
        self.m.apply(dict(quota=1,mbps=1))
        sent=self.m.uploaded
        await asyncio.wait_for(task,.2)
        self.assertEqual(self.m.uploaded,sent)
