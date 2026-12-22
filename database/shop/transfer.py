"""Run only with the portal stopped. Exactly five tables, in FK order."""
from contextlib import closing
from pathlib import Path
import hashlib
import json
import sqlite3

TABLES = ('shop_orders','shop_receipts','shop_log','shop_reply','shop_queue')

def digest(db, table):
    h=hashlib.sha256()
    cur=db.execute('SELECT * FROM '+table+' ORDER BY 1,2')
    h.update(json.dumps([c[0] for c in cur.description]).encode())
    count=0
    for row in cur:
        h.update(json.dumps(list(row),ensure_ascii=True,allow_nan=False).encode()+b'\n')
        count+=1
    return [count,h.hexdigest()]

def snapshot(db):
    result={name:digest(db,name) for name in TABLES}
    if result['shop_orders'][0]!=result['shop_receipts'][0]:
        raise RuntimeError('Order and receipt totals differ')
    if db.execute('SELECT count(*) FROM shop_orders o LEFT JOIN shop_receipts r ON o.id=r.oid WHERE r.oid IS NULL').fetchone()[0]:
        raise RuntimeError('Order without receipt')
    return result

def backup(path,target):
    with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)) as src,closing(sqlite3.connect(target)) as dst:
        src.backup(dst)
        if dst.execute('PRAGMA integrity_check').fetchall()!=[('ok',)]:
            raise RuntimeError('Failed backup integrity check')
    target.chmod(0o600)

def move(path,pg,baseline=None):
    with closing(sqlite3.connect(path.as_uri()+'?mode=rw',uri=True,timeout=4)) as db,db:
        db.execute('BEGIN IMMEDIATE')
        before=snapshot(db)
        with pg.transaction():
            pg.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ')
            if baseline is None:
                if any(v[0] for v in snapshot(pg).values()):
                    raise RuntimeError('PostgreSQL target is not empty')
                for table in TABLES:
                    with pg.cursor().copy('COPY '+table+' FROM STDIN') as cp:
                        for row in db.execute('SELECT * FROM '+table):
                            cp.write_row(row)
                if snapshot(pg)!=before:
                    raise RuntimeError('PostgreSQL verification failed')
                return before
            if before!=baseline:
                raise RuntimeError('SQLite changed after cutover, rollback refused')
            source=snapshot(pg)
            for table in reversed(TABLES):
                db.execute('DELETE FROM '+table)
            for table in TABLES:
                cur=pg.execute('SELECT * FROM '+table)
                placeholders=','.join(['?']*len(cur.description))
                db.executemany('INSERT INTO '+table+' VALUES('+placeholders+')',cur)
            if snapshot(db)!=source or any(db.execute('PRAGMA foreign_key_check('+t+')').fetchone() for t in TABLES):
                raise RuntimeError('SQLite verification failed')
            return source
