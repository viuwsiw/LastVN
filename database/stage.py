"""Private full DE candidate. No production service or writer switches."""
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess as sp
import sys
from contextlib import closing

sys.path.insert(0,str(Path(__file__).resolve().parent))
import checkpoint as cp
import migrate as m

HISTORY='var/lib/lastvn-sessions/history.sqlite'
EXT="""
CREATE TABLE portal.bot_approval(id text PRIMARY KEY,browser text UNIQUE NOT NULL,name text,
 uid bigint,expires bigint NOT NULL,state text NOT NULL);
CREATE TABLE portal.first_access_v1(name text PRIMARY KEY);
CREATE TABLE portal.vpn_history(name text NOT NULL,start bigint NOT NULL,model text NOT NULL,
 last bigint NOT NULL,PRIMARY KEY(name,start));
CREATE INDEX vpn_history_end ON portal.vpn_history(last DESC);
CREATE FUNCTION portal.clear_login() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF TG_TABLE_NAME='telegram' THEN
   DELETE FROM portal.bot_approval WHERE name=OLD.name OR uid=OLD.uid;
 ELSE
   DELETE FROM portal.first_access_v1 WHERE name=OLD.name;
   IF TG_OP='DELETE' OR OLD.pw IS DISTINCT FROM NEW.pw THEN
     DELETE FROM portal.bot_approval WHERE name=OLD.name;
   END IF;
 END IF;
 RETURN NULL;
END $$;
CREATE TRIGGER approval_link AFTER UPDATE OR DELETE ON lastvn.telegram
 FOR EACH ROW EXECUTE FUNCTION portal.clear_login();
CREATE TRIGGER first_access AFTER UPDATE OF pw,binding OR DELETE ON lastvn.accounts
 FOR EACH ROW EXECUTE FUNCTION portal.clear_login();
"""

def tables(db):
    return {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}


def copy_rows(db, source, table, columns, query):
    if not re.fullmatch('[a-z_0-9]+',source) or not re.fullmatch('[a-z_0-9]+',table):
        raise ValueError('unknown identifier')
    if [r[1] for r in db.execute('pragma table_info('+source+')')]!=columns:
        raise ValueError('unexpected columns in '+source)
    if source in ('users','telegram'):
        return
    cursor=db.execute('SELECT * FROM '+source)
    n=0
    while rows:=cursor.fetchmany(512):
        encoded=base64.b64encode(json.dumps([dict(zip(columns,row)) for row in rows],allow_nan=False).encode()).decode()
        query(f"""INSERT INTO portal.{table} SELECT * FROM jsonb_populate_recordset(
              NULL::portal.{table}, convert_from(decode('{encoded}','base64'),'UTF8')::jsonb);""")
        n+=len(rows)
    if int(query('SELECT count(*) FROM portal.'+table))!=n:
        raise ValueError('row count mismatch')
    # Compare complete multisets, including NULLs and duplicate events, in memory.
    def digest(row):
        return hashlib.sha256(json.dumps(row,separators=(',',':')).encode()).digest()
    src=sorted(digest(row) for row in db.execute('SELECT * FROM '+source))
    dst=sorted(digest(json.loads(line)) for line in query(
        'SELECT json_build_array('+','.join(columns)+') FROM portal.'+table).splitlines())
    if src!=dst:
        raise ValueError('row mismatch in '+source)


def stage(folder,project):
    name='lastvn_stage_'+secrets.token_hex(6)
    def query(statement):
        return m.sql(statement,project,name)
    with closing(m.sqlite(folder/cp.SQLITE[1])) as db:
        if not tables(db)<= {'usage','usage_upload'}:
            raise ValueError('unknown usage schema')
    data=m.snapshot(folder)
    m.sql('CREATE DATABASE '+name+' TEMPLATE template0;',project)
    print('CANDIDATE',name,flush=True)
    try:
        query('REVOKE ALL ON DATABASE '+name+' FROM PUBLIC;')
        query(m.transaction(data))
        query("BEGIN;"+(m.HERE/'portal.sql').read_text()+EXT+"COMMIT;")
        schema=json.loads(query("""SELECT json_object_agg(table_name,cols) FROM (
            SELECT table_name,json_agg(column_name ORDER BY ordinal_position) cols
            FROM information_schema.columns WHERE table_schema='portal' GROUP BY table_name) q"""))
        with closing(m.sqlite(folder/cp.SQLITE[0])) as db:
            if tables(db)!=set(schema)-{'vpn_history'}:
                print('SCHEMA_MISMATCH',sorted(tables(db)^ (set(schema)-{'vpn_history'})))
                raise ValueError('unknown portal schema')
            for table in ['sessions']+sorted(set(schema)-{'sessions','vpn_history'}):
                copy_rows(db,table,table,schema[table],query)
        with closing(m.sqlite(folder/HISTORY)) as db:
            if tables(db)!={'sessions'}:
                raise ValueError('unknown history schema')
            copy_rows(db,'sessions','vpn_history',schema['vpn_history'],query)
        query("""SELECT setval(pg_get_serial_sequence('portal.portal_visits','id'),
                 greatest(coalesce(max(id),0),1),count(*)>0) FROM portal.portal_visits""")
        query(m.transaction(data))
        print('PG_STAGE_VERIFIED',len(schema),'portal objects',len(data['limits']),'limits')
        return name
    except BaseException:
        # Only this invocation's freshly created random candidate can be removed.
        m.sql('DROP DATABASE '+name,project)
        raise


def main():
    if os.geteuid() or not Path('/etc/lastvn-central-de').is_file():
        sys.exit('DE_ROOT_REQUIRED')
    for key in list(os.environ):
        if key.startswith(('DOCKER_','COMPOSE_','PG')):
            del os.environ[key]
    os.umask(0o077)
    if sp.run(['systemctl','is-active','--quiet','lastvn-poll.service']).returncode==0:
        sys.exit('SEPARATE_AUTH_SCHEMA')
    with open('/run/lock/lastvn-stage.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        root=Path('/')
        files=[root/p for p in (*cp.SQLITE,HISTORY)]
        if any(p.is_symlink() or not p.is_file() for p in files):
            sys.exit('CHECK_SQLITE_PATHS')
        size=sum(p.stat().st_size for p in files)
        if size > 256*1024**2 or shutil.disk_usage('/root').free < 8*size+1024**3:
            sys.exit('SIZE_REVIEW_REQUIRED')
        folder,_=cp.capture(root,Path('/root'),m.PROJECT)
        dest=folder/HISTORY
        dest.parent.mkdir(parents=True,exist_ok=True)
        cp.copy_sqlite(root/HISTORY,dest)
        with (folder/'SHA256SUMS').open('a') as out:
            print(hashlib.sha256(dest.read_bytes()).hexdigest(),'',HISTORY,file=out)
        sp.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=folder,check=True)
        stage(folder,m.PROJECT)
        print('WRITERS_UNCHANGED')


if __name__=='__main__':
    try:
        main()
    except Exception as err:
        sys.exit('STAGE_FAILED '+type(err).__name__)
