"""Change the local Upgrade buffer only on the two known DE upstreams."""
import fcntl
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile
import time

BACK=Path(__file__).resolve().parent
SITES={'ws1':('lastvn-direct-ws.conf',19449),'ws2':('lastvn-ws.conf',16201)}


def tune(s,port,size):
    assert size in (16,64)
    matches=[m for m in re.finditer(rb'(?m)^\s*location\s+=\s+\S+\s*\{([^{}]*)\}',s)
             if b'proxy_pass http://127.0.0.1:%d;'%port in m[1]]
    if len(matches)!=1:
        raise RuntimeError('custom upstream')
    match=matches[0]
    body=match[1]
    if (b'proxy_http_version 1.1;' not in body or b'Upgrade $http_upgrade;' not in body
        or (port==19449 and b'proxy_buffering off;' not in body)
        or (port==16201 and b'proxy_buffering' in body)
        or re.search(rb'(?m)^\s*(include|proxy_buffer_size|proxy_buffers|proxy_busy_buffers_size)\b',body)):
        raise RuntimeError('custom buffer or upgrade')
    anchor=b'proxy_http_version 1.1;'
    assert body.count(anchor)==1
    new=body.replace(anchor,b'proxy_buffer_size %dk;\n        proxy_buffers 4 %dk;\n        '%(size,size)+anchor)
    return s[:match.start(1)]+new+s[match.end(1):]


def replace(path,before,after):
    st=path.lstat()
    assert not path.is_symlink() and path.is_file() and st.st_uid==0 and not st.st_mode&0o022
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        f=Path(tmp)/'new'
        f.write_bytes(after)
        os.chown(f,st.st_uid,st.st_gid)
        f.chmod(st.st_mode&0o777)
        assert path.read_bytes()==before
        f.replace(path)


def health():
    sp.run(['systemctl','is-active','--quiet','nginx'],check=True,timeout=5)
    sp.run([sys.executable,'-IB',str(BACK/'handshake.py')],check=True,timeout=10)


def reload():
    sp.run(['nginx','-t','-q'],check=True,capture_output=True,timeout=6)
    sp.run(['systemctl','reload','nginx'],check=True,timeout=15)
    time.sleep(2)
    health()


def main(profile,size,op):
    assert sys.flags.optimize==0 and Path('/etc/lastvn-central-de').is_file()
    assert op in ('check','apply','rollback')
    assert BACK.stat().st_uid==0 and not BACK.stat().st_mode&0o077
    name,port=SITES[profile]
    path=Path('/etc/nginx/conf.d')/name
    save=BACK/(profile+'.before')
    old=path.read_bytes()
    if op=='rollback':
        new=save.read_bytes()
        assert old==tune(new,port,int(size))
    else:
        new=tune(old,port,int(size))
        health()
        if op=='check':
            print('READY',profile,size)
            return
        with save.open('xb') as f:
            f.write(old)
            f.flush()
            os.fsync(f.fileno())
    replace(path,old,new)
    try:
        reload()
    except BaseException:
        replace(path,new,old)
        reload()
        raise
    print('OK',profile,op)


if __name__=='__main__':
    os.umask(0o077)
    with open('/run/lock/lastos-admin.lock','a') as lock, open('/run/lastvn-direct-ws.lock','a') as other:
        for f in (lock,other):
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        main(*sys.argv[1:])
