"""LastVN VPN primary. Legacy files are Xray projections and a durable traffic outbox."""
import os,sys,json,contextlib
from pathlib import Path
sys.path.insert(0,'/opt/lastvn-shop-pg/vendor')
import psycopg
from psycopg.types.json import Jsonb
STATE=Path('/etc/lastvn-vpn')
ROOT=Path('/')
def connect(role):
    key=role+'.pg'
    folder=Path(os.environ['CREDENTIALS_DIRECTORY']) if role=='vpn_meter' else STATE
    return psycopg.connect(host='/var/lib/lastvn-shop-socket',dbname='lastvn_accounts',
        user=role,password=(folder/key).read_text(),connect_timeout=3,
        options='-c search_path=pg_catalog,lastvn -c statement_timeout=4000 -c lock_timeout=1500')

def policy(db):
    result={}
    for name,q,r,p,b,reset,extra in db.execute('SELECT name,quota_bytes,mbps,port,blocked,reset_usage,extra FROM lastvn.limits'):
        result[name]=dict(extra,quota=q,mbps=r,port=p,blocked=b)
        if reset: result[name]['reset_usage']=True
    return result

def subscriptions(db):
    return {name:(token,revoked) for name,token,revoked in db.execute('SELECT name,token,revoked FROM lastvn.subscriptions')}

def files():
    cfg=json.loads((ROOT/'etc/lastos-limits.json').read_text())
    for item in cfg.values():
        for key,default in [('quota',0),('mbps',0),('blocked',False),('port',None)]:
            item.setdefault(key,default)
        if not item.get('reset_usage'):item.pop('reset_usage',None)
    revoked=ROOT/'etc/lastos-revoked.json'
    denied=set(json.loads(revoked.read_text())) if revoked.exists() else set()
    tokens={}
    for line in (ROOT/'usr/local/etc/xray/lastvn.tokens').read_text().splitlines():
        if line.strip():
            name,key=line.split()
            if name in tokens:raise ValueError('DUPLICATE_TOKEN_OWNER')
            tokens[name]=key
    return cfg,{n:(tokens.get(n),n in denied) for n in tokens.keys()|denied}

def write_policy(db,cfg,subs):
    with db.cursor() as c:
        c.executemany('INSERT INTO lastvn.identities VALUES (%s) ON CONFLICT DO NOTHING',[(n,) for n in cfg.keys()|subs.keys()])
        c.execute('DELETE FROM lastvn.subscriptions')
        c.execute('DELETE FROM lastvn.limits')
        c.executemany('INSERT INTO lastvn.subscriptions(name,token,revoked) VALUES (%s,%s,%s)',[(n,*pair) for n,pair in subs.items()])
        for name,value in cfg.items():
            extra=value.copy()
            args=[extra.pop(k) for k in ('quota','mbps','port','blocked')]
            c.execute('INSERT INTO lastvn.limits(name,quota_bytes,mbps,port,blocked,reset_usage,extra) VALUES (%s,%s,%s,%s,%s,%s,%s)',
                (name,*args,extra.pop('reset_usage',False),Jsonb(extra)))
    if (policy(db),subscriptions(db))!=(cfg,subs):raise ValueError('POLICY_VERIFY_FAILED')

@contextlib.contextmanager
def control():
    # Outer LastOS command already owns lastos-admin.lock. Nested enroll/block
    # helpers operate on Xray projections until the outer command succeeds.
    with connect('vpn_control') as db:
        db.execute('SELECT pg_advisory_xact_lock(917441)')
        before=files()
        if before!=(policy(db),subscriptions(db)):raise ValueError('VPN_POLICY_DRIFT')
        yield
        after=files()
        if after!=before:write_policy(db,*after)

def read_catalog():
    with connect('vpn_reader') as db:
        db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
        cfg=policy(db)
        subs=subscriptions(db)
        counts={n:(d or 0,u or 0) for n,d,u in db.execute('SELECT name,downloaded,uploaded FROM lastvn.traffic')}
        return cfg,subs,counts

def active(name,token):
    with connect('vpn_reader') as db:
        return bool(db.execute("""SELECT 1 FROM lastvn.subscriptions s JOIN lastvn.limits l USING(name)
            WHERE s.name=%s AND s.token=%s AND NOT s.revoked AND NOT l.blocked""",(name,token)).fetchone())

def counters(name):
    with connect('vpn_reader') as db:
        return db.execute("""SELECT coalesce(downloaded,0),coalesce(uploaded,0),quota_bytes,mbps
            FROM lastvn.limits LEFT JOIN lastvn.traffic USING(name) WHERE name=%s""",(name,)).fetchone() or (None,None,0,0)

def replay(cache):
    # The single meter serializes writes, resets and acknowledgment with its lock.
    # Absolute values make retries after lost COMMIT acknowledgments idempotent.
    rows=cache.execute('SELECT nick,d,u FROM vpn_outbox').fetchall()
    if not rows:return
    with connect('vpn_meter') as db,db.cursor() as c:
        c.executemany('INSERT INTO lastvn.identities VALUES (%s) ON CONFLICT DO NOTHING',[(r[0],) for r in rows])
        c.executemany("""INSERT INTO lastvn.traffic(name,downloaded,uploaded) VALUES (%s,%s,%s)
          ON CONFLICT(name) DO UPDATE SET downloaded=excluded.downloaded,uploaded=excluded.uploaded""",rows)
    with cache:cache.execute('DELETE FROM vpn_outbox')

def boot(cache):
    cache.execute('CREATE TABLE IF NOT EXISTS vpn_outbox(nick TEXT PRIMARY KEY,d INTEGER,u INTEGER)')
    replay(cache)
    with connect('vpn_meter') as db:
        cfg=policy(db)
        rows=db.execute('SELECT name,downloaded,uploaded FROM lastvn.traffic').fetchall()
    if not cfg or any(v.get('reset_usage') for v in cfg.values()):raise ValueError('UNSAFE_POLICY')
    with cache:
        for i,t in enumerate(('usage','usage_upload'),1):
            cache.execute('DELETE FROM '+t)
            cache.executemany('INSERT INTO '+t+' VALUES (?,?)',[(r[0],r[i]) for r in rows if r[i] is not None])
    return cfg

def drain(cache):
    try:replay(cache)
    except psycopg.Error as error:
        print('PG_TRAFFIC_PENDING',type(error).__name__,flush=True)
