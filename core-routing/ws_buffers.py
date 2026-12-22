"""Reversible nginx buffer adjustment for the dedicated DE WebSocket location."""
import fcntl
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

SITE=Path('/etc/nginx/conf.d/lastvn-direct-ws.conf')
ROLE=Path('/etc/lastvn-direct-ws/role')
BACK=Path('/root/lastvn-ws-buffer-v1')


def tune(data):
    # A single managed location. No other vhosts, upgrades, headers or URLs change.
    locations=[m for m in re.finditer(rb'(?m)^\s*location\s+=\s+\S+\s*\{([^{}]*)\}',data)
               if re.search(rb'(?m)^\s*proxy_pass\s+http://127\.0\.0\.1:19449;\s*$',m[1])]
    if len(locations)!=1:
        raise RuntimeError('UNKNOWN_WS_LOCATION')
    loc=locations[0]
    body=loc[1]
    if (not re.search(rb'(?m)^\s*proxy_set_header\s+Upgrade\s+\$http_upgrade;',body)
            or not re.search(rb'(?m)^\s*proxy_buffering\s+off;',body)
            or re.search(rb'(?m)^\s*(include|proxy_busy_buffers_size)\s',body)):
        raise RuntimeError('CUSTOM_WS_LOCATION')
    # Before ceeb60b neither directive was emitted. Only supply defaults
    # inside the managed Upgrade location. Do not rewrite inherited scopes.
    anchor=rb'(?m)^([ \t]*)proxy_pass[ \t]+http://127\.0\.0\.1:19449;[ \t]*(\r?\n)'
    if len(re.findall(anchor,body))!=1:
        raise RuntimeError('AMBIGUOUS_WS_PROXY')
    missing=[]
    for directive,args in ((b'proxy_buffer_size',b''),(b'proxy_buffers',b'4 ')):
        matches=list(re.finditer(rb'(?m)^[ \t]*'+directive+rb'\b',body))
        if len(matches)>1:
            raise RuntimeError('DUPLICATE_'+directive.decode().upper())
        if not matches:
            missing.append(directive+b' '+args+b'64k;')
            continue
        pattern=(rb'(?m)^[ \t]*'+directive+rb'[ \t]+'
                 +(rb'4[ \t]+' if args else b'')
                 +rb'(16[kK]|64[kK]|16384|65536)[ \t]*;[ \t]*(?:#[^\r\n]*)?\r?$')
        match=re.search(pattern,body)
        if not match:
            raise RuntimeError('CUSTOM_'+directive.decode().upper()+'_PRESERVED')
        if match[1].lower() in (b'16k',b'16384'):
            body=body[:match.start(1)]+b'64k'+body[match.end(1):]
    if missing:
        proxy=re.search(anchor,body)
        extra=b''.join(proxy[1]+line+proxy[2] for line in missing)
        body=body[:proxy.end()]+extra+body[proxy.end():]
    return data[:loc.start(1)]+body+data[loc.end(1):]


def replace(old,new):
    with tempfile.TemporaryDirectory(dir=SITE.parent) as tmp:
        path=Path(tmp)/'new'
        path.write_bytes(new)
        st=SITE.stat()
        os.chown(path,st.st_uid,st.st_gid)
        path.chmod(st.st_mode & 0o777)
        if SITE.is_symlink() or SITE.read_bytes()!=old:
            raise RuntimeError('LATER_CHANGE_PRESERVED')
        os.replace(path,SITE)


def run(*cmd):
    subprocess.run(cmd,check=True,capture_output=True,timeout=25)


def reload_nginx():
    run('nginx','-t','-q')
    run('systemctl','reload','nginx')
    run('systemctl','is-active','--quiet','nginx')


def deploy(rollback):
    if (SITE.is_symlink() or SITE.stat().st_uid!=os.geteuid() or SITE.stat().st_mode & 0o022
            or BACK.is_symlink()):
        raise RuntimeError('UNSAFE_PATH')
    old=SITE.read_bytes()
    if rollback:
        new=(BACK/'original').read_bytes()
        if new==old or tune(new)!=old:
            raise RuntimeError('LATER_CHANGE_PRESERVED')
    else:
        new=tune(old)
        if new==old:
            print('WS_BUFFER_ALREADY_64K NO_CHANGES')
            return
        if BACK.exists():
            raise RuntimeError('BACKUP_EXISTS')
        run('systemctl','is-active','--quiet','nginx')
        run('nginx','-t','-q')
        with tempfile.TemporaryDirectory(dir=BACK.parent) as tmp:
            folder=Path(tmp)/'backup'
            folder.mkdir(mode=0o700)
            (folder/'original').write_bytes(old)
            (folder/'buffers.py').write_bytes(Path(__file__).read_bytes())
            folder.rename(BACK)
    replace(old,new)
    try:
        reload_nginx()
    except BaseException:
        replace(new,old)
        reload_nginx()
        if not rollback:
            BACK.rename(BACK.with_name(BACK.name+'.failed.'+str(time.time_ns())))
        raise
    if rollback:
        BACK.rename(BACK.with_name(BACK.name+'.restored.'+str(time.time_ns())))
    print('WS_BUFFER_RESTORED' if rollback else 'WS_BUFFER_64K')


if __name__=='__main__':
    os.umask(0o077)
    if os.geteuid() or sys.argv[1:] not in (['apply'],['rollback']):
        sys.exit('DE root: apply|rollback')
    try:
        if sys.argv[1]=='apply' and ROLE.read_text().strip()!='de':
            sys.exit('DE_ONLY')
        with open('/run/lock/lastos-admin.lock','a') as lock, open('/run/lastvn-direct-ws.lock','a') as other:
            for file in (lock,other):
                fcntl.flock(file,fcntl.LOCK_EX|fcntl.LOCK_NB)
            deploy(sys.argv[1]=='rollback')
    except (RuntimeError,subprocess.SubprocessError,OSError) as exc:
        sys.exit('WS_BUFFER_STOPPED '+str(exc))
