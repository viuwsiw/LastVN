"""One-way, repeat-safe shadow import. Never replace a different PostgreSQL dataset."""
import base64
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess as sp
import sys
from contextlib import closing

HERE = Path(__file__).resolve().parent
PROJECT = 'lastvn-pg17'
TABLES = {
    'identities':'name',
    'accounts':'name,salt,pw,mail,binding',
    'telegram':'name,uid',
    'subscriptions':'name,token,revoked',
    'limits':'name,quota_bytes,mbps,port,blocked,reset_usage,extra',
    'traffic':'name,downloaded,uploaded',
}


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('duplicate key')
    return result


def sqlite(path):
    conn = sqlite3.connect(path.resolve().as_uri()+'?mode=ro', uri=True, timeout=3)
    conn.execute('PRAGMA query_only=ON')
    conn.execute('BEGIN')
    return conn


def snapshot(root, *, vpn_only=False):
    data = {k:[] for k in TABLES}
    if not vpn_only:
        with closing(sqlite(root/'var/lib/lastvn-portal/accounts.db')) as db:
            for name,salt,pw,mail,binding in db.execute('SELECT name,salt,pw,mail,binding FROM users'):
                if (salt is None)!=(pw is None):
                    raise ValueError('incomplete password')
                if salt is not None:
                    if not isinstance(pw,bytes) or not isinstance(salt,bytes) or not pw or not salt:
                        raise ValueError('unsupported hash')
                    salt,pw = salt.hex(),pw.hex()
                data['accounts'].append([name,salt,pw,mail,binding])
            data['telegram'] = [list(r) for r in db.execute('SELECT name,uid FROM telegram')]
        if not data['accounts']:
            raise ValueError('empty accounts')
    policy = json.loads((root/'etc/lastos-limits.json').read_text(),object_pairs_hook=unique)
    for name,p in policy.items():
        quota,rate,port,blocked,reset = [p.pop(k,v) for k,v in (
            ('quota',0),('mbps',0),('port',None),('blocked',False),('reset_usage',False))]
        if type(blocked)!=bool or type(reset)!=bool:
            raise ValueError('unknown limit flags')
        data['limits'].append([name,quota,rate,port,blocked,reset,p])
    revoked = root/'etc/lastos-revoked.json'
    denied = json.loads(revoked.read_text()) if revoked.exists() else []
    if not isinstance(denied,list):
        raise ValueError('unsupported revocation format')
    tokens = unique([line.split() for line in (root/'usr/local/etc/xray/lastvn.tokens').read_text().splitlines() if line.strip()])
    for name in set(tokens)|set(denied):
        data['subscriptions'].append([name,tokens.get(name),name in denied])
    with closing(sqlite(root/'var/lib/lastos-limits/usage.db')) as db:
        down = dict(db.execute('SELECT nick,bytes FROM usage'))
        up = dict(db.execute('SELECT nick,bytes FROM usage_upload')) if db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='usage_upload'").fetchone() else {}
    for name in down.keys()|up.keys():
        data['traffic'].append([name,down.get(name),up.get(name)])
    data['identities'] = [[name] for name in {row[0] for rows in data.values() for row in rows}]
    for rows in data.values():
        rows.sort(key=lambda r:r[0])
        if any(not re.fullmatch('[A-Za-z0-9_.-]{1,64}',r[0]) for r in rows):
            raise ValueError('invalid identifier')
    return data


def compose(*args,project=PROJECT):
    local=['--host','unix:///var/run/docker.sock'] if project in (PROJECT,'lastvn-unified17') else []
    return ['docker',*local,'compose','-f',str(HERE/'compose.yaml'),'-p',project,*args]


def sql(statement,project=PROJECT,db='lastvn'):
    command=compose('exec','-T','-u','postgres','db','psql','-XqAt','-v','ON_ERROR_STOP=1','-d',db,project=project)
    result=sp.run(command,input=statement.encode(),capture_output=True,timeout=120)
    if result.returncode:
        # COPY error details may contain personal fields.
        raise RuntimeError('PG_TRANSACTION_FAILED')
    return result.stdout.decode().strip()


def staged(data):
    for table,cols in TABLES.items():
        encoded=base64.b64encode(json.dumps(data[table],allow_nan=False).encode()).decode()
        fields=[]
        for i,col in enumerate(cols.split(',')):
            val=f'v->>{i}'
            if col in ('salt','pw'):
                val=f"decode({val},'hex')"
            elif col=='extra':
                val=f'v->{i}'
            elif col in ('uid','downloaded','uploaded','quota_bytes','mbps','port'):
                val=f'({val})::bigint'
            elif col in ('blocked','reset_usage','revoked'):
                val=f'({val})::boolean'
            fields.append(val+' AS '+col)
        yield table,cols,f"""
        CREATE TEMP TABLE tmp_{table} ON COMMIT DROP AS
        SELECT {','.join(fields)} FROM jsonb_array_elements(convert_from(decode('{encoded}','base64'),'UTF8')::jsonb) AS a(v);
        """


def transaction(data):
    chunks=['BEGIN;', "SET LOCAL lock_timeout='3s';","SELECT pg_advisory_xact_lock(19451945);",
            (HERE/'schema.sql').read_text()]
    chunks.append("CREATE TEMP TABLE initial ON COMMIT DROP AS SELECT NOT EXISTS (SELECT FROM lastvn.identities) AS empty;")
    for table,cols,stage in staged(data):
        chunks.append(stage)
        chunks.append(f"""
        LOCK TABLE lastvn.{table} IN SHARE ROW EXCLUSIVE MODE;
        INSERT INTO lastvn.{table} ({cols}) SELECT * FROM tmp_{table}
        WHERE (SELECT empty FROM initial);
        DO $$ BEGIN
        IF EXISTS ((SELECT {cols} FROM lastvn.{table} EXCEPT ALL SELECT * FROM tmp_{table})
          UNION ALL (SELECT * FROM tmp_{table} EXCEPT ALL SELECT {cols} FROM lastvn.{table}))
        THEN RAISE EXCEPTION 'verify failed'; END IF;
        END $$;""")
    return '\n'.join(chunks+['COMMIT;'])


def refresh_sql(data):
    """Update only monotone counters, with exact comparisons under one lock."""
    parts=["BEGIN;", "SET LOCAL lock_timeout='3s';", "SELECT pg_advisory_xact_lock(19451945);",
           "CREATE TEMP TABLE drift(label text) ON COMMIT DROP;"]
    for table,cols,stage in staged(data):
        parts.extend([stage, f"LOCK TABLE lastvn.{table} IN SHARE ROW EXCLUSIVE MODE;"])
        if table!='traffic':
            parts.append(f"""INSERT INTO drift SELECT '{table}' WHERE EXISTS (
                (SELECT {cols} FROM lastvn.{table} EXCEPT ALL SELECT * FROM tmp_{table})
                UNION ALL (SELECT * FROM tmp_{table} EXCEPT ALL SELECT {cols} FROM lastvn.{table}));""")
    parts.append("""
    INSERT INTO drift SELECT 'traffic_reset_or_missing' WHERE EXISTS (
        SELECT FROM lastvn.traffic p LEFT JOIN tmp_traffic t USING(name)
        WHERE t.name IS NULL OR (p.downloaded IS NOT NULL AND
            (t.downloaded IS NULL OR t.downloaded<p.downloaded))
        OR (p.uploaded IS NOT NULL AND (t.uploaded IS NULL OR t.uploaded<p.uploaded)));
    INSERT INTO lastvn.traffic AS old(name,downloaded,uploaded)
      SELECT * FROM tmp_traffic WHERE NOT EXISTS (SELECT FROM drift)
      ON CONFLICT(name) DO UPDATE SET downloaded=excluded.downloaded,uploaded=excluded.uploaded
      WHERE (old.downloaded,old.uploaded) IS DISTINCT FROM (excluded.downloaded,excluded.uploaded);
    DO $$ BEGIN
      IF NOT EXISTS (SELECT FROM drift) AND EXISTS (
        (SELECT name,downloaded,uploaded FROM lastvn.traffic EXCEPT ALL SELECT * FROM tmp_traffic)
        UNION ALL (SELECT * FROM tmp_traffic EXCEPT ALL SELECT name,downloaded,uploaded FROM lastvn.traffic))
      THEN RAISE EXCEPTION 'counter verification failed'; END IF;
    END $$;
    SELECT label FROM drift ORDER BY label;
    COMMIT;""")
    return '\n'.join(parts)


def changes(before,after):
    drift=[k for k in TABLES if k!='traffic' and before[k]!=after[k]]
    current={name:(down,up) for name,down,up in after['traffic']}
    for name,*old in before['traffic']:
        if name not in current or any(x is not None and (y is None or y<x)
                                      for x,y in zip(old,current[name])):
            drift.append('traffic_reset_or_missing')
            break
    return drift


def refresh():
    first=snapshot(Path('/'))
    data=snapshot(Path('/'))
    drift=changes(first,data)
    if drift:
        sys.exit('SOURCE_CHANGED '+','.join(drift))
    blocked=sql(refresh_sql(data))
    if blocked:
        sys.exit('PG_REFRESH_BLOCKED '+','.join(blocked.splitlines()))
    latest=snapshot(Path('/'))
    drift=changes(data,latest)
    if drift:
        sys.exit('PG_SNAPSHOT_STALE_AFTER_COMMIT '+','.join(drift))
    print('PG_SHADOW_VERIFIED' if data==latest else 'PG_STATIC_VERIFIED TRAFFIC_ADVANCED')


def pg_read(candidate=False):
    docker = ['docker','--host','unix:///var/run/docker.sock']
    def cmd(*opts, query=None):
        return sp.run(docker+list(opts), input=query, text=True, capture_output=True,
                      check=True, timeout=12).stdout
    container, = cmd('ps','--filter','label=com.docker.compose.project='+PROJECT,
                     '--filter','label=com.docker.compose.service=db','-q').split()
    if not re.fullmatch('[a-f0-9]{12,64}', container):
        raise ValueError()
    psql=('exec','-i','-u','postgres',container,'psql','-XqAt','-v','ON_ERROR_STOP=1','-U','postgres','-d')
    db='lastvn'
    if candidate:
        info=json.loads(cmd('inspect','--format','{{json .Mounts}}',container))
        print('PG_NETWORK',cmd('inspect','--format','{{.HostConfig.NetworkMode}}',container).strip(),'socket_mount',
              any(m['Destination'] in ('/run/postgresql','/var/run/postgresql') for m in info))
        names=cmd(*psql,'lastvn',query="""BEGIN READ ONLY;
            SELECT datname FROM pg_database WHERE datname ~ '^lastvn_stage_[0-9a-f]{12}$';
            ROLLBACK;""").splitlines()
        if len(names)!=1 or not re.fullmatch('lastvn_stage_[0-9a-f]{12}',names[0]):
            sys.exit('STOP_STAGE_COUNT '+str(len(names)))
        db=names[0]
        print('CANDIDATE',db)
    statements = ["BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY",
                  "SET LOCAL statement_timeout = '4s'", "SET LOCAL lock_timeout = '1s'"]
    for table, fields in TABLES.items():
        fields = fields.replace('salt,pw',"encode(salt,'hex'),encode(pw,'hex')")
        statements.append(f"SELECT json_build_array('{table}',{fields}) FROM lastvn.{table}")
    result = cmd(*psql,db,query=';\n'.join(statements)+';\nROLLBACK;\n')
    rows = {k:[] for k in TABLES}
    for line in result.splitlines():
        table,*values=json.loads(line)
        rows[table].append(values)
    for values in rows.values():
        values.sort(key=lambda r:r[0])
    return rows


def compare_pg(before, pg, after):
    if changes(before,after):
        return 'PG_SOURCE_CHANGED_RETRY'
    mismatch=[k for k in TABLES if k!='traffic' and pg[k]!=after[k]]
    if mismatch:
        return 'PG_STATIC_DIFF '+','.join(mismatch)
    if pg['traffic']==after['traffic']:
        return 'PG_SHADOW_MATCH'
    return ('PG_STATIC_MATCH TRAFFIC_DIVERGED' if changes(pg,after)
            else 'PG_STATIC_MATCH TRAFFIC_BEHIND')


def classes():
    rows=json.loads(sp.check_output(['tc','-s','-d','-j','class','show','dev','lo'],
                                    timeout=4,stderr=sp.DEVNULL))
    return {r['handle']:{**r,**r.get('options',{}),**r.get('stats',{})}
            for r in rows if r.get('handle','').startswith('ab00:')}


def direction(a,b,seconds):
    if not a or not b or 'bytes' not in a or 'bytes' not in b or b['bytes']<a['bytes']:
        return '?','?','?'
    rate=round((b['bytes']-a['bytes'])/seconds/125000,1)
    ceil=round(b['ceil']/125000,1) if isinstance(b.get('ceil'),(int,float)) else '?'
    drops=b['drops']-a['drops'] if 'drops' in a and 'drops' in b else '?'
    return rate,ceil,drops


def audit():
    import time
    for unit in ('lastvn-hq','lastos-limits','lastvn-data','lastvn-portal','lastvn-subscription'):
        status=sp.run(['systemctl','is-active',unit],capture_output=True,text=True,timeout=4)
        files=set()
        try:
            pid=int(sp.check_output(['systemctl','show','-p','MainPID','--value',unit],timeout=3))
            for fd in Path(f'/proc/{pid}/fd').iterdir():
                try:
                    path=os.readlink(fd)
                    if path in ('/var/lib/lastvn-portal/accounts.db','/var/lib/lastos-limits/usage.db'):
                        files.add(Path(path).name)
                except OSError:
                    pass
        except (ValueError,OSError,sp.SubprocessError):
            pass
        print(unit,status.stdout.strip() or 'unknown',*('SQLITE_OPEN='+name for name in sorted(files)))
    try:
        before=snapshot(Path('/'))
        pg=pg_read()
        after=snapshot(Path('/'))
        print(compare_pg(before,pg,after),'accounts',len(pg['accounts']),'limits',len(pg['limits']))
    except Exception as e:
        print('PG_UNVERIFIED',type(e).__name__)
    path=Path('/etc/lastos-limits.json')
    limits=json.loads(path.read_bytes(),object_pairs_hook=unique)
    try:
        policy=json.loads(Path('/etc/lastvn-hq.json').read_bytes())
        print('HQ pool/PIR Mbps',policy['pool'],policy['pir'])
    except Exception:
        print('HQ_POLICY_UNKNOWN')
    print('QOS 10s ...',flush=True)
    first=classes()
    start=time.monotonic()
    time.sleep(10)
    last=classes()
    elapsed=time.monotonic()-start
    if limits!=json.loads(path.read_bytes()):
        print('LIMITS_CHANGED_RETRY')
        return
    print('user port cap_Mbps quantum_D/U avg_D/U_Mbps ceil_D/U_Mbps drops_D/U')
    for name,p in sorted(limits.items()):
        if not re.fullmatch('[A-Za-z0-9_.-]{1,64}',name):
            continue
        port=p.get('port')
        if p.get('blocked') or type(port)!=int or not 16100<=port<17100:
            print(name,'BLOCKED' if p.get('blocked') else 'UNKNOWN_PORT')
            continue
        keys=[f'ab00:{0x100+2*(port-16100)+d:x}' for d in (1,0)]
        stats=[direction(first.get(k),last.get(k),elapsed) for k in keys]
        quantum='/'.join(str(last.get(k,{}).get('quantum','?')) for k in keys)
        print(name,port,p.get('mbps','?'),quantum,*('/'.join(map(str,pair)) for pair in zip(*stats)))


def preflight():
    """Only inspect the unique staging database. Never fall back to lastvn."""
    import hashlib
    import importlib.util
    import sqlite3 as sqlite
    print('HOST',sys.version.split()[0], 'SQLite',sqlite.sqlite_version,
          'drivers',','.join(n for n in ('psycopg','psycopg2','pg8000')
                             if importlib.util.find_spec(n)) or 'none')
    for unit in ('lastvn-portal','lastvn-data','lastvn-manager','lastos-limits','lastvn-subscription'):
        result=sp.run(['systemctl','show',unit,'-p','ActiveState,User,DynamicUser,PrivateNetwork'],
                      capture_output=True,text=True,timeout=5)
        info=dict(row.split('=',1) for row in result.stdout.splitlines() if '=' in row)
        print(unit,info.get('ActiveState','unknown'),info.get('User') or 'default',
              'dynamic',info.get('DynamicUser','?'),'private_net',info.get('PrivateNetwork','?'))
    scripts=[Path('/usr/local/sbin')/n for n in ('lastos-limits','lastos-subscriptions')]
    scripts.extend(Path('/opt/lastvn-portal')/n for n in (
        'portal.py','sync.py','telegram_bot.py','vpn_sessions.py','manager_service.py'))
    for path in scripts:
        if path.is_file():
            body=path.read_bytes()
            print(path.name,hashlib.sha256(body).hexdigest()[:16],
                  'sqlite_refs',body.count(b'sqlite3'),'pg_refs',body.count(b'psycopg'))
        else:
            print(path.name,'missing')
    before=snapshot(Path('/'))
    pg=pg_read(candidate=True)
    after=snapshot(Path('/'))
    print('STAGE_CHECK',compare_pg(before,pg,after))
    print('STAGE_ROWS',*(k+'='+str(len(v)) for k,v in pg.items()))
    print('LIVE_ROWS',*(k+'='+str(len(v)) for k,v in after.items()))
    print('READ_ONLY_DONE')


def main():
    if os.geteuid() or not Path('/etc/lastvn-central-de').is_file():
        sys.exit('DE_ROOT_REQUIRED')
    if sys.argv[1:] not in (['check'],['import'],['refresh'],['audit'],['preflight']):
        sys.exit('check | import | refresh | audit | preflight')
    if sp.run(['systemctl','is-active','--quiet','lastvn-poll.service']).returncode==0:
        sys.exit('SEPARATE_AUTH_SCHEMA')
    if sys.argv[1]=='preflight':
        return preflight()
    if sys.argv[1]=='audit':
        return audit()
    if sys.argv[1] in ('import','refresh'):
        if not Path('/var/run/docker.sock').is_socket():
            sys.exit('LOCAL_DOCKER_REQUIRED')
        for key in list(os.environ):
            if key.startswith(('DOCKER_','COMPOSE_','PG')):
                del os.environ[key]
        os.umask(0o077)
        if sys.argv[1]=='refresh':
            return refresh()
        snapshot(Path('/'))
        sp.run(compose('up','-d','--wait','--wait-timeout','90'),check=True)
    data=snapshot(Path('/'))
    print(' '.join(f'{k}={len(v)}' for k,v in data.items()),flush=True)
    if sys.argv[1]== 'check':
        return
    if snapshot(Path('/'))!=data:
        sys.exit('SOURCE_CHANGED_RETRY')
    sql(transaction(data))
    print('PG_SHADOW_VERIFIED' if snapshot(Path('/'))==data else 'PG_SNAPSHOT_ALREADY_STALE')


if __name__=='__main__':
    try:
        main()
    except Exception as exc:
        sys.exit('PG_STOPPED '+type(exc).__name__)
