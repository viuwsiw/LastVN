"""Remove only the DE phishing feed, retaining the current gateway policy."""
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess as sp
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from yt_ads import GW, UNIT, active, validate, replace, restart, need

ASSET = Path('/usr/local/share/xray/lastvn-phishing.dat')
BACK = Path('/root/lastvn-phishing-v1')
REF = 'ext:lastvn-phishing.dat:PHISHING'
WARNING = Path('/root/LastVN-warning404/core-routing')


def strip_feed(data):
    cfg = json.loads(data)
    rules = cfg['routing']['rules']
    hits = [r for r in rules if REF in r.get('domain', [])]
    if hits:
        need([r.get('outboundTag') for r in hits] == ['lastvn-warning404','block','block'],
             'UNEXPECTED_FEED_RULES')
        for rule in hits:
            names = rule['domain']
            need(len(names)>1 and names.count(REF)==1,'UNSAFE_EMPTY_RULE')
            names.remove(REF)
    need(ASSET.name not in json.dumps(cfg), 'OTHER_FEED_REFERENCE')
    return (json.dumps(cfg, ensure_ascii=False, indent=2)+'\n').encode() if hits else data


def cron():
    if not shutil.which('crontab'):
        need(not Path('/var/spool/cron/crontabs/root').exists(),'CHECK_ROOT_CRON')
        return b''
    result = sp.run(['crontab','-l'],capture_output=True,env=dict(os.environ,LC_ALL='C'),timeout=10)
    if result.returncode == 1 and b'no crontab for root' in result.stderr:
        return b''
    need(result.returncode == 0,'CHECK_ROOT_CRON')
    return result.stdout


def unschedule(table):
    keep = []
    for line in table.splitlines(keepends=True):
        if line.lstrip().startswith(b'#') or b'phishing.py' not in line:
            keep.append(line)
            continue
        need(re.fullmatch(rb'\s*(?:[\d*/,.-]+\s+){5}(?:/usr/bin/)?python3\s+-IB\s+'
                          rb'/root/LastVN-warning404/core-routing/phishing\.py\s+(?:update|apply)\s*',line),
             'CUSTOM_CRON_REVIEW')
    return b''.join(keep)


def deploy(apply):
    info = GW.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid==0 and active(UNIT),'CHECK_DE_GATEWAY')
    before = GW.read_bytes()
    after = strip_feed(before)
    table = cron()
    newtable = unschedule(table)
    need(not ASSET.is_symlink() and not BACK.is_symlink(),'UNSAFE_PATH')
    asset, backup = ASSET.exists(), BACK.exists()
    if not asset and not backup and before == after and table == newtable:
        print('PHISHING_OFF')
        return
    need(asset == backup == (before != after),'INCONSISTENT_INSTALLATION')
    if asset:
        need(ASSET.is_file() and ASSET.stat().st_uid==0 and BACK.is_dir() and
             BACK.stat().st_uid==0 and (BACK/GW.name).is_file(),'CHECK_FEED_BACKUP')
        for path in (Path('/usr/local/etc/xray/config.json'),Path('/etc/lastvn-direct-ws/config.json')):
            if path.exists():
                need(ASSET.name.encode() not in path.read_bytes(),'OTHER_XRAY_USES_FEED')
        sys.path.insert(0,str(WARNING))
        from warning_check import verify_gateway
        validate(after)
    print('FEED_RULES',3 if asset else 0,'CRON_REMOVED_ON_APPLY',len(table.splitlines())-len(newtable.splitlines()))
    if not apply:
        print('ROLLBACK_READY')
        return
    folder = Path(tempfile.mkdtemp(prefix='lastvn-phishing-off-',dir=BACK.parent))
    print('BACKUP',folder,flush=True)
    (folder/GW.name).write_bytes(before)
    if table != newtable:
        (folder/'crontab').write_bytes(table)
    if asset:
        shutil.copyfile(ASSET,folder/ASSET.name)
    need(GW.read_bytes()==before and cron()==table,'CONCURRENT_CHANGE')
    try:
        if table != newtable:
            sp.run(['crontab','-'],input=newtable,check=True,timeout=10)
            need(cron()==newtable,'CRON_MISMATCH')
        if asset:
            replace(GW,after,info)
            restart()
            verify_gateway(json.loads(after))
            need(GW.read_bytes()==after and ASSET.read_bytes()==(folder/ASSET.name).read_bytes(),
                 'CONCURRENT_CHANGE')
            BACK.rename(folder/'installation')
            ASSET.unlink()
    except BaseException:
        if (folder/'installation').exists():
            (folder/'installation').rename(BACK)
        if asset and GW.read_bytes()==after:
            if not ASSET.exists():
                shutil.copyfile(folder/ASSET.name,ASSET)
                ASSET.chmod(0o644)
            replace(GW,before,info)
            restart()
            print('RESTORED_PREVIOUS_GATEWAY')
        if table != newtable and cron()==newtable:
            sp.run(['crontab','-'],input=table,check=True,timeout=10)
        raise
    print('PHISHING_OFF')


if __name__ == '__main__':
    import fcntl
    need(os.getuid()==0 and Path('/etc/lastvn-central-de').is_file(),'DE_ROOT_ONLY')
    need(sys.argv[1:] in (['check'],['apply']),'USE_CHECK_OR_APPLY')
    os.umask(0o077)
    signal.signal(signal.SIGHUP,signal.SIG_IGN)
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
        deploy(sys.argv[1]=='apply')
