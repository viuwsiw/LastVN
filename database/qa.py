"""QA in a dedicated local container. Synthetic data only."""
import hashlib
import json
from pathlib import Path
import secrets
import sqlite3
import subprocess as sp
import tempfile
from contextlib import closing
import migrate as m
import checkpoint


def fixture(p):
    for sub in ['var/lib/lastvn-portal','var/lib/lastos-limits','usr/local/etc/xray','etc']:
        (p/sub).mkdir(parents=True)
    token=secrets.token_hex(16)
    binding=hashlib.sha256(token.encode()).hexdigest()
    salt=secrets.token_bytes(16)
    pw=hashlib.scrypt(b'test only',salt=salt,n=32768,r=8,p=2,maxmem=80<<20)
    with closing(sqlite3.connect(p/'var/lib/lastvn-portal/accounts.db')) as db:
        db.executescript('CREATE TABLE users(name,salt,pw,mail,binding); CREATE TABLE telegram(name,uid);')
        db.execute('INSERT INTO users VALUES(?,?,?,?,?)',('demo',salt,pw,"a'b@example.org",binding))
        db.execute('INSERT INTO users VALUES(?,?,?,?,?)',('other',b'A2ID'+secrets.token_bytes(16),secrets.token_bytes(32),None,None))
        db.execute("INSERT INTO telegram VALUES('demo',5500000000)")
        db.commit()
    with closing(sqlite3.connect(p/'var/lib/lastos-limits/usage.db')) as db:
        db.executescript("""CREATE TABLE usage(nick,bytes); CREATE TABLE usage_upload(nick,bytes);
            INSERT INTO usage VALUES('demo',4294967296); INSERT INTO usage_upload VALUES('demo',123);""")
    (p/'usr/local/etc/xray/lastvn.tokens').write_text('demo '+token)
    (p/'etc/lastos-revoked.json').write_text('["former"]')
    (p/'etc/lastos-limits.json').write_text(json.dumps({'demo':dict(quota=10<<30,mbps=500,port=19455)}))


def qa(project,p):
    fixture(p)
    data=m.snapshot(p)
    def query(sql,db='lastvn'):
        return m.sql(sql,project,db)
    query(m.transaction(data))
    query(m.transaction(data))
    assert query('SELECT uid,mbps,remaining_bytes FROM lastvn.personal_limits')=='5500000000|500|6442450944'
    assert query("SELECT revoked FROM lastvn.subscriptions WHERE name='former'")=='t'
    salt,pw=query("SELECT encode(salt,'hex'),encode(pw,'hex') FROM lastvn.accounts WHERE name='demo'").split('|')
    assert hashlib.scrypt(b'test only',salt=bytes.fromhex(salt),n=32768,r=8,p=2,maxmem=80<<20).hex()==pw
    with closing(sqlite3.connect(p/checkpoint.SQLITE[0])) as db:
        db.execute('PRAGMA journal_mode=WAL')
        db.execute('CREATE TABLE sessions (id TEXT)')
        db.execute("INSERT INTO sessions VALUES('fixture')")
        db.commit()
        folder,drift=checkpoint.capture(p,p,project)
        assert not drift
        with closing(sqlite3.connect(folder/checkpoint.SQLITE[0])) as copy:
            assert copy.execute('SELECT id FROM sessions').fetchone()==('fixture',)
    sp.run(['sha256sum','-c','SHA256SUMS'],cwd=folder,check=True)
    print('IMPORT REPEAT LOGIN LIMITS REVOKED OK')
    changed=m.snapshot(p)
    changed['limits'][0][2]=1000
    try:
        query(m.transaction(changed))
    except RuntimeError:
        pass
    else:
        raise AssertionError('drift not rejected')
    assert query('SELECT mbps FROM lastvn.personal_limits')=='500'
    print('DRIFT ROLLBACK OK')
    grown=m.snapshot(p)
    grown['traffic'][0][1]+=100
    assert checkpoint.compare(grown,project)=={'traffic'}
    assert not query(m.refresh_sql(grown))
    assert not query(m.refresh_sql(grown))
    assert not m.changes(data,grown)
    assert 'traffic_reset_or_missing' in m.changes(grown,data)
    assert 'traffic_reset_or_missing' in query(m.refresh_sql(data))
    changed['traffic'][0][1]+=200
    assert checkpoint.compare(changed,project)=={'limits','traffic'}
    assert query(m.refresh_sql(changed))=='limits'
    assert query('SELECT downloaded FROM lastvn.traffic')==str((4<<30)+100)
    print('TRAFFIC ADVANCE REPEAT RESET STATIC DRIFT OK')
    query('CREATE DATABASE restored')
    cmd=m.compose('exec','-T','-u','postgres','db',project=project)
    for n in (1,4,12):
        stats=sp.check_output(cmd+['pgbench','-n','-c',str(n),'-t','100','-f','-','lastvn'],
                              input=b'SELECT remaining_bytes FROM lastvn.personal_limits WHERE uid=5500000000;\n').decode()
        assert 'number of failed transactions: 0' in stats
        print(n, 'clients',next(line for line in stats.splitlines() if 'latency average' in line))
    dump=(folder/'lastvn.dump').read_bytes()
    sp.run(cmd+['pg_restore','-e','-d','restored'],input=dump,check=True)
    for t in m.TABLES:
        stmt=f"SELECT json_agg(r ORDER BY name) FROM lastvn.{t} r"
        if t=='traffic':
            assert query('SELECT downloaded FROM lastvn.traffic','restored')==str(4<<30)
        else:
            assert query(stmt)==query(stmt,'restored')
    print('DUMP RESTORE ALL TABLES OK')
    from portal_rehearsal import rehearse
    rehearse(lambda statement: query(statement,'restored'))


if __name__=='__main__':
    project='lvtest'+secrets.token_hex(5)
    try:
        sp.run(m.compose('up','-d','--wait','--wait-timeout','80',project=project),check=True)
        with tempfile.TemporaryDirectory() as d:
            qa(project,Path(d))
    finally:
        sp.run(m.compose('down','-v',project=project),check=True)
