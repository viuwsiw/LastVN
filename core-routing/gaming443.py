"""Optional DE UDP/443 sidecar for the BBR release of LastVN Gaming."""
import fcntl
import hashlib
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time
from types import ModuleType

BASE = Path('/opt/lastvn-gaming/gaming.py')
DIGEST = 'af895484a20c797d667f970bead991e3380550dc9691ddab4068bacdff430003'
SCRIPT = BASE.with_name('gaming443.py')
PRIMARY = 'lastvn-gaming-sync.service'
TITLE = '🇩🇪 LastVN | Gaming 🎮 · UDP 443'


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def variant(path=BASE):
    # Reuse the exact account validation, meter routing and HMAC of the installed
    # BBR release in a private module. Never edit or restart the main listener.
    code = path.read_bytes()
    require(hashlib.sha256(code).hexdigest() == DIGEST, 'GAMING_BBR_VERSION_REQUIRED')
    g = ModuleType('gaming443_base')
    g.__file__ = str(path)
    exec(compile(code, str(path), 'exec'), g.__dict__)
    g.PORT, g.TITLE = 443, TITLE
    g.RUN = Path('/run/lastvn-gaming443')
    g.LINKS, g.CONFIG = g.RUN/'links.json', g.RUN/'server.json'
    g.SYNC = 'lastvn-gaming443-sync.service'
    g.EDGE = 'xray-lastvn-gaming443.service'
    g.UNITS = {
        g.SYNC: f"""[Unit]
Description=LastVN Gaming UDP 443 credential sync
After={PRIMARY}
BindsTo={PRIMARY}
PartOf={PRIMARY}
[Service]
RuntimeDirectory=lastvn-gaming443
RuntimeDirectoryMode=0700
ExecStart=/usr/bin/python3 -IB {SCRIPT} sync
ExecStopPost=/usr/bin/systemctl --no-block stop {g.EDGE}
Restart=on-failure
RestartSec=5
UMask=0077
ProtectSystem=strict
ProtectHome=true
NoNewPrivileges=true
[Install]
WantedBy={PRIMARY}
""",
        g.EDGE: f"""[Unit]
Description=LastVN Gaming Hysteria 2 UDP 443
After=network.target
[Service]
DynamicUser=yes
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
LoadCredential=server.json:{g.CONFIG}
ExecStart={g.XRAY} run -c %d/server.json
Restart=on-failure
RestartSec=3
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
NoNewPrivileges=true
LimitNOFILE=65536
"""
    }
    return g


def hook(g):
    return (g.HOOK.replace('LastVN gaming v1', 'LastVN gaming443 v1')
            .replace('/run/lastvn-gaming/', '/run/lastvn-gaming443/')
            .replace('gaming_lines.insert(1,', 'gaming_lines.insert(2,'))


def patch(g, text):
    extra = hook(g)
    require(text.count(g.HOOK) == 1, 'PRIMARY_SUBSCRIPTION_HOOK_REQUIRED')
    if extra in text:
        require(text.count(extra) == 1, 'DUPLICATE_HOOK')
        return text
    require('LastVN gaming443' not in text, 'CUSTOM_SUBSCRIPTION_HOOK')
    return text.replace(g.HOOK, g.HOOK + extra)


def replace_sub(g, before, after):
    if before == after:
        return
    compile(after, str(g.SUB), 'exec')
    mode = g.SUB.stat().st_mode & 0o777
    require(g.SUB.read_text() == before, 'SUB_CHANGED')
    g.save(g.SUB, after.encode(), mode)
    try:
        g.restart_sub()
    except BaseException:
        g.save(g.SUB, before.encode(), mode)
        g.restart_sub()
        raise


def ready(g):
    return (g.active(g.SYNC) and g.LINKS.exists()
            and 0 <= time.time()-g.LINKS.stat().st_mtime < 30 and g.listening())


def install(g, undo):
    require(Path('/etc/lastvn-central-de').is_file(), 'DE_ONLY')
    require(g.SUB.is_file() and not g.SUB.is_symlink() and g.SUB.stat().st_uid == 0, 'UNKNOWN_SUB')
    before = g.SUB.read_text()
    for name, body in g.UNITS.items():
        path = g.UNIT/name
        require(not path.is_symlink() and (not path.exists() or path.read_text()==body), 'UNIT_CONFLICT')
        if not path.exists():
            state = sp.run(['systemctl','show','-p','LoadState','--value',name],
                           text=True, stdout=sp.PIPE, timeout=5).stdout.strip()
            require(state=='not-found', 'FOREIGN_UNIT')
    if undo:
        require(SCRIPT.is_file() and SCRIPT.read_bytes()==Path(__file__).read_bytes(), 'UNKNOWN_INSTALL')
        replace_sub(g, before, before.replace(hook(g), ''))
        g.remove_units()
        print('GAMING_443_REMOVED')
        return
    after = patch(g, before)
    compile(after, str(g.SUB), 'exec')
    require(g.active(PRIMARY) and g.active('xray-lastvn-gaming.service') and g.active(g.CG),
            'PRIMARY_NOT_READY')
    if all((g.UNIT/u).exists() for u in g.UNITS) and ready(g):
        replace_sub(g, before, after)
        print('GAMING_443_ACTIVE')
        return
    require(not any((g.UNIT/u).exists() for u in g.UNITS), 'ROLLBACK_443_FIRST')
    require(not sp.check_output(['ss','-Huan','sport = :443']).strip(), 'UDP_443_BUSY')
    cfg, links = g.current()
    require(links, 'NO_ELIGIBLE_ACCOUNTS')
    with tempfile.TemporaryDirectory(dir=g.APP) as tmp:
        test = Path(tmp)/'server.json'
        g.save(test, g.json.dumps(cfg).encode())
        sp.run([g.XRAY,'run','-test','-c',str(test)],check=True,timeout=10,
               stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    backup = Path(tempfile.mkdtemp(prefix='lastvn-gaming443-', dir='/root'))
    g.save(backup/g.SUB.name, before.encode(), g.SUB.stat().st_mode & 0o777)
    print('BACKUP',backup)
    g.save(SCRIPT, Path(__file__).read_bytes())
    try:
        for unit, body in g.UNITS.items():
            g.save(g.UNIT/unit, body.encode(), 0o644)
        sp.run(['systemd-analyze','verify',*(str(g.UNIT/unit) for unit in g.UNITS)],
               check=True, timeout=30)
        g.system('daemon-reload')
        g.system('enable','--now',g.SYNC)
        for _ in range(60):
            time.sleep(.3)
            if ready(g):
                break
        else:
            raise RuntimeError('UDP_443_START_FAILED')
        replace_sub(g, before, after)
    except BaseException:
        g.remove_units()
        raise
    print('GAMING_443_ACTIVE')


if __name__ == '__main__':
    require(os.geteuid()==0, 'ROOT_REQUIRED')
    gaming = variant()
    if sys.argv[1:]==['sync']:
        gaming.sync()
    elif sys.argv[1:] in (['apply'], ['rollback']):
        with open('/run/lock/lastos-admin.lock','a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            install(gaming, sys.argv[1]=='rollback')
    else:
        sys.exit('gaming443.py apply|rollback')
