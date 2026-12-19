"""One-file DE update. Keep the existing account routing and per-user caps."""
import fcntl
import json
import os
from pathlib import Path
import subprocess as sp
import tempfile
import time

HQ = Path('/opt/lastvn-hq/hq.py')
READY = Path('/run/lastvn-hq/ready')
SERVICE = 'lastvn-hq.service'
BACKUP = Path('/root/lastvn-before-demand')
MARK = '# Demand scheduling by HTB'


def patch(text):
    if MARK in text:
        return text
    def edit(old, new):
        nonlocal text
        if text.count(old)!=1:
            raise ValueError('UNKNOWN_HQ '+old[:60])
        text = text.replace(old, new)
    for expected in ("owner = limits.get('mama_test', {})",
                     "cfg['_preferred_port'] = owner['port']",
                     '131072 if preferred else 65536',
                     "account_htb(cfg, str(2+d), m, cfg['cir'], cfg['pir']"):
        if expected not in text:
            raise ValueError('PRIORITY_VERSION_REQUIRED')
    edit("""    # Same HTB priority band, twice the DRR quantum for spare capacity.
    # Lift only the adaptive part of a ceiling, never the guaranteed rate or PIR.""",
         """    # Demand scheduling by HTB. Only backlogged leaves borrow, with
    # twice the deficit quantum for the preferred account in both directions.""")
    edit("""    if preferred:
        ceil = min(cfg['pir'], rate + 2 * (ceil - rate))
""", "")
    original = """    # Divide the directional budget across enabled accounts, in whole Mbps.
    validate(cfg, [])
    if ports:
        budget = cfg['pool'] // (2 if cfg['shared'] else 1)
        cfg = dict(cfg, cir=min(cfg['cir'], budget // len(ports)))
"""
    if original in text:
        edit(original, '')
    edit("""        cfg['_preferred_port'] = owner['port']
    validate(cfg, ports)""", """        cfg['_preferred_port'] = owner['port']
    # Validate the configured policy before deriving the runtime floor.
    # HTB needs a positive rate. An empty leaf consumes no service.
    validate(cfg, [])
    cfg = dict(cfg, cir=1)
    validate(cfg, ports)""")
    edit('    from metrics import balance, sample','    from metrics import sample')
    edit('    ceilings = {}\n','')
    edit("""            if old:
                for p in set(old[1]) & set(new[1]):
                    for d in (0,1):
                        m = leaf(p,d)
                        if m in ceilings:
                            account_htb(old[0],str(2+d),m,old[0]['cir'],old[0]['pir'],'change')
            prev, ceilings = {}, {}""", """            prev = {}""")
    edit('            balance(*old, prev, current, leaf, lambda *args: account_htb(old[0], *args), ceilings)\n','')
    return text


def write(data):
    with tempfile.NamedTemporaryFile(dir=HQ.parent,delete=False) as f:
        f.write(data)
        os.fchmod(f.fileno(),HQ.stat().st_mode & 0o777)
    Path(f.name).replace(HQ)


def coverage():
    path = Path('/etc/lastvn-direct-ws/config.json')
    if not path.is_file():
        return
    try:
        config = json.loads(path.read_bytes())
        tags = {r.get('outboundTag','') for r in config.get('routing',{}).get('rules',[])}
        if not any(t.startswith('lastos-limit-') for t in tags):
            print('DIRECT_WS_NO_ACCOUNT_ROUTES')
    except (OSError,ValueError,TypeError,AttributeError):
        print('DIRECT_WS_UNKNOWN')


def apply(undo):
    if HQ.is_symlink() or HQ.stat().st_uid or BACKUP.is_symlink():
        raise ValueError('UNSAFE_FILE')
    old = HQ.read_bytes()
    if undo:
        if BACKUP.stat().st_uid or patch(BACKUP.read_text()).encode()!=old:
            raise ValueError('HQ_CHANGED')
        target = BACKUP.read_bytes()
    else:
        if not READY.is_file():
            raise ValueError('HQ_NOT_READY')
        coverage()
        target = patch(old.decode()).encode()
        if target==old:
            print('DEMAND_ALREADY_INSTALLED')
            return
        if BACKUP.exists():
            if BACKUP.stat().st_uid or BACKUP.read_bytes()!=old:
                raise ValueError('OTHER_BACKUP')
        else:
            with BACKUP.open('xb') as f:
                f.write(old)
        print('BACKUP',BACKUP,flush=True)
    compile(target,str(HQ),'exec')
    restarted = False
    try:
        write(target)
        sp.run(['/usr/bin/python3','-B',str(HQ),'check'],check=True)
        restarted = True
        stamp = time.time_ns()
        sp.run(['systemctl','restart',SERVICE],check=True)
        for _ in range(60):
            if READY.exists() and READY.stat().st_mtime_ns>=stamp:
                sp.run(['systemctl','is-active','--quiet',SERVICE],check=True)
                print('HQ_RESTORED' if undo else 'HQ_DEMAND_OK mama_test_weight=2')
                return
            time.sleep(.5)
        raise RuntimeError('HQ_NOT_READY')
    except BaseException:
        write(old)
        if restarted:
            sp.run(['systemctl','restart',SERVICE],check=True)
        raise


if __name__=='__main__':
    import sys
    os.umask(0o077)
    if os.geteuid() or not Path('/etc/lastvn-central-de').is_file():
        raise SystemExit('DE_ROOT_REQUIRED')
    if sys.argv[1:] not in (['apply'], ['rollback']):
        raise SystemExit('apply | rollback')
    with open('/run/lock/lastos-admin.lock','a') as f:
        fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        apply(sys.argv[1]=='rollback')
