"""Verify account rows in both directions. Shop tables remain in lastvn_shop."""
import hashlib,sqlite3,json
from contextlib import closing

def need(ok,message):
    if not ok: raise RuntimeError(message)

def tables(db,pg):
    src={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'") if not r[0].startswith(('shop_','sqlite_'))}
    dst={r[0] for r in pg.execute("SELECT table_name FROM information_schema.tables WHERE table_schema='portal'")}
    need(src==dst,'ACCOUNT_SCHEMA_DIFFERENCE')
    return ['users','sessions']+sorted(src-{'users','sessions'})

def fingerprint(conn,table):
    cur=conn.execute('SELECT * FROM '+table)
    cols=[c[0] for c in cur.description]
    def digest(row):
        return hashlib.sha256(json.dumps(list(row),default=lambda v:v.hex()).encode()).digest()
    items=sorted(map(digest,cur))
    return [cols,len(items),hashlib.sha256(b''.join(items)).hexdigest()]

def copy(path,pg,baseline=None, *, rehearsal=False):
    with closing(sqlite3.connect(path.as_uri()+'?mode=rw',uri=True,timeout=4)) as db,db,pg.transaction(force_rollback=rehearsal):
        db.execute('BEGIN IMMEDIATE')
        pg.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ')
        names=tables(db,pg)
        before={t:fingerprint(db,t) for t in names}
        if baseline is not None:
            need(before==baseline,'SQLITE_CHANGED')
            for t in reversed(names): db.execute('DELETE FROM '+t)
        for t in names:
            if baseline is None:
                need(not pg.execute('SELECT 1 FROM '+t+' LIMIT 1').fetchone(),'PG_NOT_EMPTY')
                with pg.cursor().copy('COPY '+t+' FROM STDIN') as cp:
                    for row in db.execute('SELECT * FROM '+t): cp.write_row(row)
            else:
                params=','.join(['?']*len(before[t][0]))
                db.executemany('INSERT INTO '+t+' VALUES('+params+')',pg.execute('SELECT * FROM '+t))
        for t in names: need(fingerprint(db,t)==fingerprint(pg,t),'DATA_MISMATCH '+t)
        if baseline is not None:
            need(not db.execute('PRAGMA foreign_key_check').fetchone(),'FOREIGN_KEY_CHECK')
        return before
