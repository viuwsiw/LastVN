"""Offload counter snapshots without letting older commits undo quota resets."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import upload

WORKER='''class UsageWriter:
    def __init__(self, path, lock):
        self.path, self.lock = path, lock

    def commit(self, frozen):
        from contextlib import closing
        with closing(open_db(self.path)) as db:
            db.execute("PRAGMA busy_timeout=250")
            db.execute("PRAGMA synchronous=NORMAL")
            flush_usage(db, frozen)

    async def save(self, meters):
        from types import SimpleNamespace
        async with self.lock:
            pending = [(m, SimpleNamespace(name=m.name, used=m.used, uploaded=m.uploaded,
                                           saved=m.saved, saved_uploaded=m.saved_uploaded))
                       for m in meters if (m.used,m.uploaded)!=(m.saved,m.saved_uploaded)]
            if not pending:
                return
            work = asyncio.create_task(asyncio.to_thread(self.commit, [r for _,r in pending]))
            try:
                await asyncio.shield(work)
            except asyncio.CancelledError:
                # A worker thread cannot be interrupted. Join before a reset or final flush.
                await work
                raise
            except sqlite3.OperationalError as exc:
                if getattr(exc,'sqlite_errorcode',0) & 255 not in (sqlite3.SQLITE_BUSY,sqlite3.SQLITE_LOCKED):
                    raise
                print("USAGE_BUSY retry next snapshot", flush=True)
                return
            for meter, snapshot in pending:
                meter.saved, meter.saved_uploaded = snapshot.used, snapshot.uploaded


'''
def patch(data):
    src=data.decode()
    if WORKER in src: return data
    edits=[
        ('class Meter:',WORKER+'class Meter:'),
        ('        self.lock = asyncio.Lock()\n        self.apply(settings)', '        self.lock = asyncio.Lock()\n        self.background = None\n        self.apply(settings)'),
        ('                    flush_usage(self.db, (self,))','                    if self.background is None:\n                        flush_usage(self.db, (self,))\n                    else:\n                        await self.background.save((self,))'),
        ('                    meter = Meter(name, settings, db)','                    meter = Meter(name, settings, db)\n                    meter.background = background'),
        ('        lock = asyncio.Lock()\n        server = None','        lock = asyncio.Lock()\n        background = UsageWriter(db_path, lock)\n        server = None'),
        ('                flush_usage(db, (meter for _, meter, _ in listeners.values()))','                await background.save(meter for _, meter, _ in listeners.values())'),
    ]
    for before,after in edits:
        if src.count(before)!=1: raise RuntimeError('UNSUPPORTED_METER '+before.strip()[:32])
        src=src.replace(before,after)
    if 'async with lock:\n                    await reconcile(' not in src:raise RuntimeError('CUSTOM_CONTROL')
    compile(src,'lastos-limits','exec')
    return src.encode()

if __name__=='__main__':
    import os,fcntl,signal
    upload.BACK=Path('/root/lastvn-usage-async')
    upload.patch=patch
    if os.geteuid() or sys.argv[1:] not in (['apply'],['check'],['rollback']):sys.exit('DE root: apply | rollback | check')
    os.umask(0o077)
    for sig in (signal.SIGHUP,signal.SIGTERM):signal.signal(sig,upload.interrupted)
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if upload.TARGET.is_symlink() or upload.TARGET.stat().st_uid or upload.TARGET.stat().st_mode & 0o022:
            sys.exit('UNSAFE_TARGET')
        if sys.argv[1]=='check':
            patch(upload.TARGET.read_bytes())
            print('METER_PATCH_COMPATIBLE')
        elif sys.argv[1]=='apply':
            if patch(upload.TARGET.read_bytes())==upload.TARGET.read_bytes():sys.exit('ALREADY_ASYNC')
            upload.apply()
            print('ASYNC_USAGE_ACTIVE')
        else:upload.rollback()
