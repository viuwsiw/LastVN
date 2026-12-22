from pathlib import Path
import asyncio,runpy,tempfile,sqlite3,unittest,time

module=runpy.run_path(str(Path(__file__).resolve().parents[1]/'lastos-limits.py'))

class Background(unittest.IsolatedAsyncioTestCase):
    async def test_locked_writer(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'usage.db'
            db=sqlite3.connect(path)
            self.addCleanup(db.close)
            db.execute('pragma journal_mode=WAL')
            db.execute('CREATE TABLE usage(nick text primary key, bytes integer)')
            db.execute(module['UPLOAD_SCHEMA'])
            m=module['Meter']('test',dict(quota=0,mbps=0),db)
            worker=module['UsageWriter'](path,asyncio.Lock())
            m.used=22
            db.execute('BEGIN IMMEDIATE')
            job=asyncio.create_task(worker.save([m]))
            ticks=0
            while not job.done():
                await asyncio.sleep(.01)
                ticks+=1
            await job
            self.assertGreater(ticks,5)
            self.assertEqual(m.saved,0)
            db.rollback()
            m.uploaded=33
            job=asyncio.create_task(worker.save([m]))
            await asyncio.sleep(0)
            m.used=55
            await job
            self.assertEqual(m.saved,22)
            await worker.save([m])
            self.assertEqual(db.execute('select bytes from usage').fetchone()[0],55)
            self.assertEqual(db.execute('select bytes from usage_upload').fetchone()[0],33)

if __name__=='__main__': unittest.main()
