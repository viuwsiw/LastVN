"""Private, non-destructive pre-cutover checkpoint for the embedded LastOS portal."""
import hashlib
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess as sp
import sys
import tempfile
from contextlib import closing

sys.path.insert(0,str(Path(__file__).resolve().parent))
import migrate as m

SQLITE = ('var/lib/lastvn-portal/accounts.db','var/lib/lastos-limits/usage.db')
FILES = ('etc/lastos-limits.json','usr/local/etc/xray/lastvn.tokens','etc/lastos-revoked.json')


def copy_sqlite(source,target):
    # Include committed WAL pages. Do not copy the main file with cp.
    with closing(sqlite3.connect(source.resolve().as_uri()+'?mode=ro',uri=True)) as src:
        with closing(sqlite3.connect(target)) as dst:
            src.backup(dst,pages=256,sleep=0.1)
            if dst.execute('PRAGMA integrity_check').fetchall()!=[('ok',)]:
                raise ValueError('bad SQLite backup')
            dst.execute('PRAGMA journal_mode=DELETE')
    target.chmod(0o600)


def compare(data,project):
    # Only emit table names, never row contents. Temporary tables are session-local.
    parts=['BEGIN ISOLATION LEVEL REPEATABLE READ;', "SET LOCAL lock_timeout='3s';"]
    for table,cols,stage in m.staged(data):
        parts.append(stage)
        if table=='traffic':
            parts.append("""SELECT 'traffic_reset_or_missing' WHERE EXISTS (
               SELECT FROM lastvn.traffic p LEFT JOIN tmp_traffic t USING(name)
               WHERE t.name IS NULL OR (p.downloaded IS NOT NULL AND
               (t.downloaded IS NULL OR t.downloaded<p.downloaded))
               OR (p.uploaded IS NOT NULL AND (t.uploaded IS NULL OR t.uploaded<p.uploaded)));""")
        parts.append(f"""SELECT '{table}' WHERE EXISTS (
          (SELECT {cols} FROM lastvn.{table} EXCEPT ALL SELECT * FROM tmp_{table})
          UNION ALL (SELECT * FROM tmp_{table} EXCEPT ALL SELECT {cols} FROM lastvn.{table}));""")
    parts.append('ROLLBACK;')
    return set(m.sql('\n'.join(parts),project).splitlines())


def capture(root,parent,project):
    folder=Path(tempfile.mkdtemp(prefix='lastvn-checkpoint-',dir=parent))
    print('PRIVATE_PATH',folder,flush=True)
    try:
        for name in SQLITE+FILES:
            src=root/name
            dst=folder/name
            if name==FILES[-1] and not src.exists():
                continue
            if src.is_symlink() or not src.is_file():
                raise ValueError('unexpected source')
            dst.parent.mkdir(parents=True,exist_ok=True)
            if name in SQLITE:
                copy_sqlite(src,dst)
            else:
                shutil.copyfile(src,dst)
                dst.chmod(0o600)
        saved=m.snapshot(folder)
        cmd=m.compose('exec','-T','-u','postgres','db',project=project)
        dump=folder/'lastvn.dump'
        with dump.open('xb') as f:
            os.fchmod(f.fileno(),0o600)
            sp.run(cmd+['pg_dump','--lock-wait-timeout=5s','-Fc','lastvn'],stdout=f,check=True,timeout=120)
            os.fsync(f.fileno())
        with dump.open('rb') as f:
            toc=sp.check_output(cmd+['pg_restore','-l'],stdin=f,timeout=60).decode()
        if not all('TABLE DATA lastvn '+t+' ' in toc for t in m.TABLES):
            raise ValueError('incomplete archive')
        with dump.open('rb') as f:
            sp.run(cmd+['pg_restore','-f','/dev/null'],stdin=f,check=True,timeout=90)
        drift=compare(saved,project)
        drift.update(m.changes(saved,m.snapshot(root)))
        files=sorted(p for p in folder.rglob('*') if p.is_file())
        with (folder/'SHA256SUMS').open('x') as out:
            for path in files:
                with path.open('rb') as src:
                    digest=hashlib.file_digest(src,'sha256').hexdigest()
                print(digest,'',path.relative_to(folder),file=out)
        print('CHECKPOINT_OK')
        if drift-{'traffic'}:
            print('CUTOVER_BLOCKED',','.join(sorted(drift)))
        elif drift:
            print('STATIC_MATCH TRAFFIC_ADVANCED')
        else:
            print('SNAPSHOT_MATCH')
        return folder,drift
    except BaseException:
        print('INCOMPLETE_CHECKPOINT')
        raise


if __name__=='__main__':
    os.umask(0o077)
    if os.geteuid() or not Path('/etc/lastvn-central-de').is_file():
        sys.exit('DE_ROOT_REQUIRED')
    if sp.run(['systemctl','is-active','--quiet','lastvn-poll.service']).returncode==0:
        sys.exit('SEPARATE_AUTH_SCHEMA')
    for key in list(os.environ):
        if key.startswith(('DOCKER_','COMPOSE_','PG')):
            del os.environ[key]
    try:
        result,drift=capture(Path('/'),Path('/root'),m.PROJECT)
        if drift-{'traffic'}:
            sys.exit(2)
    except Exception as exc:
        sys.exit('CHECKPOINT_FAILED '+type(exc).__name__)
