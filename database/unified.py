"""Private, one-shot DE rehearsal. Does not switch any application writer."""
import fcntl
import hashlib
import json
from itertools import zip_longest
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
from contextlib import closing

sys.path.insert(0,str(Path(__file__).resolve().parent))
import stage
from stage import m,cp

PROJECT='lastvn-unified17'
SHOP=('shop_orders','shop_receipts','shop_log','shop_queue','shop_reply')

def receipts(folder):
    with closing(m.sqlite(folder/cp.SQLITE[0])) as db:
        for account,terms,consent,raw in db.execute("""SELECT account,terms,consent,receipt
              FROM shop_orders LEFT JOIN shop_receipts ON id=oid"""):
            if not raw:
                raise ValueError('missing receipt')
            rec=json.loads(raw)
            checks,docs=rec['checks'],rec['documents']
            labels={k:v['label'] for k,v in checks.items()}
            version=hashlib.sha256(json.dumps([labels,docs],sort_keys=True,ensure_ascii=False).encode()).hexdigest()
            if not version==terms==consent==rec['version']:
                raise ValueError('receipt version')
            for k in ('consent','terms'):
                if checks[k]['checked'] is not True or checks[k]['sha256']!=hashlib.sha256(docs[k].encode()).hexdigest():
                    raise ValueError('document mismatch')
            if checks['register']['checked'] is not (True if account=='new' else None):
                raise ValueError('registration mismatch')
    print('RECEIPTS_OK')


def permissions(project,name):
    def query(stmt):
        return m.sql(stmt,project,name)
    query((m.HERE/'roles.sql').read_text())
    for role,allowed,forbidden in [
        ('lv_store','portal.shop_orders','lastvn.subscriptions'),
        ('lv_vpn','lastvn.limits','portal.shop_log')]:
        query(f'BEGIN READ ONLY; SET LOCAL ROLE {role}; SELECT count(*) FROM {allowed}; ROLLBACK;')
        if query(f"SELECT has_table_privilege('{role}','{forbidden}','select')")!='f':
            raise RuntimeError('ACL_MISMATCH')
    print('ROLE_ISOLATION_OK')

def dump_check(project,name,folder):
    cmd=m.compose('exec','-T','-u','postgres','db',project=project)
    archive=folder/'unified.dump'
    with archive.open('xb') as f:
        os.fchmod(f.fileno(),0o600)
        sp.run(cmd+['pg_dump','-Fc',name],stdout=f,stderr=sp.PIPE,check=True,timeout=240)
        os.fsync(f.fileno())
    target='restore_'+name
    m.sql('CREATE DATABASE '+target+' TEMPLATE template0',project)
    try:
        m.sql('REVOKE ALL ON DATABASE '+target+' FROM PUBLIC',project)
        with archive.open('rb') as f:
            sp.run(cmd+['pg_restore','-e','-d',target],stdin=f,check=True,stderr=sp.PIPE,timeout=240)
        sql="""SELECT table_schema||'.'||table_name FROM information_schema.tables
          WHERE table_schema IN ('lastvn','portal') ORDER BY 1"""
        tables=m.sql(sql,project,name).splitlines()
        if not tables or any('portal.'+t not in tables for t in SHOP):
            raise ValueError('missing tables')
        # Compare ordered per-row fingerprints without returning PII to the console.
        checks='\n'.join(f"SELECT '{t}',count(*),md5(string_agg(md5(row_to_json(r)::text),'' ORDER BY md5(row_to_json(r)::text))) FROM {t} r;" for t in tables)
        checks+="SELECT schemaname,sequencename,last_value FROM pg_sequences WHERE schemaname='portal' ORDER BY 1,2;"
        if m.sql(checks,project,name)!=m.sql(checks,project,target):
            raise RuntimeError('RESTORE_MISMATCH')
        print('UNIFIED_RESTORE_OK',len(tables),'relations')
    finally:
        m.sql('DROP DATABASE '+target,project)
    with archive.open('rb') as f,(folder/'SHA256SUMS').open('a') as out:
        print(hashlib.file_digest(f,'sha256').hexdigest(),'',archive.name,file=out)

def changed(folder,root):
    saved,live_data=m.snapshot(folder),m.snapshot(root)
    changes=m.changes(saved,live_data)
    if saved['traffic']!=live_data['traffic']:
        changes.append('traffic')
    with closing(m.sqlite(folder/cp.SQLITE[0])) as old,closing(m.sqlite(root/cp.SQLITE[0])) as live:
        for t in SHOP:
            statement='SELECT * FROM '+t+' ORDER BY 1,2'
            if any(a!=b for a,b in zip_longest(old.execute(statement),live.execute(statement))):
                changes.append(t)
    return changes

def local(*args):
    return sp.check_output(['docker','--host','unix:///var/run/docker.sock',*args],text=True,timeout=20).strip()

def main():
    if os.geteuid() or not Path('/etc/lastvn-central-de').is_file():
        sys.exit('DE_ROOT_REQUIRED')
    for key in list(os.environ):
        if key.startswith(('PG','DOCKER_','COMPOSE_')):
            del os.environ[key]
    os.umask(0o077)
    if sys.argv[1:]==['stop']:
        if Path('/opt/lastvn-shop-pg/enabled').exists(): sys.exit('LIVE_SHOP_DATABASE')
        sp.run(m.compose('stop',project=PROJECT),check=True)
        return
    if sys.argv[1:]!=['stage']: sys.exit('stage | stop')
    if local('ps','-aq','--filter','label=com.docker.compose.project='+PROJECT) or local('volume','ls','-q','--filter','name=^'+PROJECT+'_data$'):
        sys.exit('UNIFIED_ALREADY_EXISTS')
    if sp.run(['systemctl','is-active','--quiet','lastvn-poll.service']).returncode==0:
        sys.exit('SEPARATE_AUTH_SCHEMA')
    root=Path('/')
    files=[root/p for p in (*cp.SQLITE,stage.HISTORY)]
    if any(p.is_symlink() or not p.is_file() for p in files):
        sys.exit('CHECK_SQLITE_PATHS')
    size=sum(p.stat().st_size for p in files)
    data_root=Path(local('info','--format','{{.DockerRootDir}}'))
    if size>256*1024**2 or min(shutil.disk_usage(p).free for p in ('/root',data_root))<12*size+1024**3:
        sys.exit('SIZE_REVIEW_REQUIRED')
    if int(Path('/proc/meminfo').read_text().split('MemAvailable:')[1].split()[0])<800*1024:
        sys.exit('MEMORY_REVIEW_REQUIRED')
    folder,_=cp.capture(root,Path('/root'),m.PROJECT)
    dest=folder/stage.HISTORY
    dest.parent.mkdir(parents=True,exist_ok=True)
    cp.copy_sqlite(root/stage.HISTORY,dest)
    with (folder/'SHA256SUMS').open('a') as out:
        print(hashlib.sha256(dest.read_bytes()).hexdigest(),'',stage.HISTORY,file=out)
    with closing(m.sqlite(folder/cp.SQLITE[0])) as db:
        if not set(SHOP)<=stage.tables(db):sys.exit('SHOP_SCHEMA_MISSING')
    receipts(folder)
    try:
        sp.run(m.compose('up','-d','--wait','--wait-timeout','90',project=PROJECT),check=True)
        name=stage.stage(folder,PROJECT)
        permissions(PROJECT,name)
        dump_check(PROJECT,name,folder)
        sp.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=folder,check=True)
        delta=changed(folder,root)
        print('SOURCE_DRIFT',','.join(delta) or 'none_checked_fields')
        print('UNIFIED_STAGE_OK',name,'WRITERS_UNCHANGED')
    except BaseException:
        sp.run(m.compose('stop',project=PROJECT),check=False)
        raise

if __name__=='__main__':
    with open('/run/lock/lastvn-stage.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        try:
            main()
        except Exception as exc:
            sys.exit('UNIFIED_STOPPED '+type(exc).__name__)
