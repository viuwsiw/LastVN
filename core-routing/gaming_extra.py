"""LastVN DE optional Hysteria 2 Salamander and TUIC v5 listeners."""
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import platform
import subprocess as sp
import sys
import tarfile
import tempfile
import time
from types import ModuleType
from urllib.parse import quote
import uuid

BASE = Path('/opt/lastvn-gaming/gaming.py')
DIGEST = 'af895484a20c797d667f970bead991e3380550dc9691ddab4068bacdff430003'
SCRIPT = BASE.with_name('gaming_extra.py')
PRIMARY = 'lastvn-gaming-sync.service'
HY, TUIC = 19461, 19462
TITLES = ('🇩🇪 LastVN |  Gaming №1 🎮 - TRUE 1,5 Gbit/s',
          '🇩🇪 LastVN |  Gaming №2 🎮 - TRUE 1,5 Gbit/s')
PACKAGE = 'sing-box-1.14.10-linux-amd64'
URL = f'https://github.com/SagerNet/sing-box/releases/download/v1.14.10/{PACKAGE}.tar.gz'
ARCHIVE_HASH = '735c69efe07748af75f29ab5cb6c75b233980cc8591cb8439b037e2d1d1d00ef'
BINARY_HASH = 'ad30edb02d7341fdadc7ec9d84e4a31206a001c6a6f99347bac3c3d1a18de39a'
BIN = Path('/usr/local/lib/lastvn-gaming')/PACKAGE
RUN = Path('/run/lastvn-gaming-extra')
SYNC = 'lastvn-gaming-extra-sync.service'
EDGE = 'hysteria-lastvn-extra.service'
UNITS = {SYNC: f"""[Unit]
Description=LastVN Gaming extra account sync
After={PRIMARY}
BindsTo={PRIMARY}
PartOf={PRIMARY}
[Service]
RuntimeDirectory=lastvn-gaming-extra
RuntimeDirectoryMode=0700
ExecStart=/usr/bin/python3 -IB {SCRIPT} sync
ExecStopPost=/usr/bin/systemctl --no-block stop {EDGE}
Restart=on-failure
RestartSec=5
UMask=0077
ProtectSystem=strict
ProtectHome=true
NoNewPrivileges=true
[Install]
WantedBy={PRIMARY}
""", EDGE: f"""[Unit]
Description=LastVN Gaming Salamander and TUIC v5
After=network.target
[Service]
DynamicUser=yes
LoadCredential=server.json:{RUN}/server.json
ExecStart={BIN} run -c %d/server.json
Restart=on-failure
RestartSec=3
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
NoNewPrivileges=true
LimitNOFILE=65536
"""}
HOOK = r'''        # LastVN Gaming extra v1
        if CENTRAL_DE and not split:
            try:
                import hashlib as extra_hash
                import time as extra_time
                extra_path = Path('/run/lastvn-gaming-extra/links.json')
                if 0 <= extra_time.time() - extra_path.stat().st_mtime < 30:
                    extra_key = extra_hash.sha256((nick+'\0'+token).encode()).hexdigest()
                    pair = json.loads(extra_path.read_bytes()).get(extra_key)
                    if (isinstance(pair, list) and len(pair) == 2 and
                            pair[0].startswith('hysteria2://') and pair[1].startswith('tuic://')):
                        lines_extra = decoded_profiles(profile.strip())
                        if lines_extra:
                            pos = 1
                            while pos < len(lines_extra) and lines_extra[pos].startswith('hysteria2://'):
                                pos += 1
                            lines_extra[pos:pos] = [x for x in pair if x not in lines_extra]
                            profile = base64.b64encode('\n'.join(lines_extra).encode())
            except (OSError, ValueError, TypeError, AttributeError):
                pass
'''


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def variant(path=BASE):
    code = path.read_bytes()
    require(hashlib.sha256(code).hexdigest()==DIGEST, 'GAMING_BBR_VERSION_REQUIRED')
    g = ModuleType('gaming_extra_base')
    g.__file__ = str(path)
    exec(compile(code, str(path), 'exec'), g.__dict__)
    g.SYNC, g.EDGE, g.UNITS = SYNC, EDGE, UNITS
    g.RUN, g.CONFIG, g.LINKS = RUN, RUN/'server.json', RUN/'links.json'
    return g


def derive(key, purpose):
    return hmac.new(key, ('LastVN-extra-v1/'+purpose).encode(), hashlib.sha256).hexdigest()


def build(g, base, original, secret):
    # g.current() has already checked token, expiry, blocked state and local meter ownership.
    primary, = base['inbounds']
    cert, = primary['streamSettings']['tlsSettings']['certificates']
    tls = dict(enabled=True, alpn=['h3'], certificate=cert['certificate'],key=cert['key'])
    obfs = derive(secret, 'salamander')
    hy = dict(type='hysteria2',tag='hy',listen=g.IP,listen_port=HY,tls=tls,
              obfs=dict(type='salamander',password=obfs),users=[],ignore_client_bandwidth=True)
    tu = dict(type='tuic',tag='tuic',listen=g.IP,listen_port=TUIC,tls=tls,
              congestion_control='bbr',users=[])
    meters = {item['tag']:item for item in base['outbounds']}
    identities = {c['auth']:c['email'] for c in primary['settings']['clients']}
    links, rules, outs = {}, [], []
    for key, link in sorted(original.items()):
        auth = link.split('://',1)[1].split('@',1)[0]
        name = identities[auth]
        tag = 'lastos-limit-'+name
        settings = meters[tag]['settings']
        peer, = settings.get('vnext',[settings])
        client, = peer.get('users',[peer])
        require(peer['address']=='127.0.0.1' and client.get('encryption','none')=='none'
                and not client.get('flow'), 'UNSUPPORTED_METER')
        outs.append(dict(type='vless',tag=tag,server='127.0.0.1',server_port=peer['port'],
                         uuid=str(uuid.UUID(client['id'])),packet_encoding='xudp'))
        rules.append(dict(auth_user=[name], action='route',outbound=tag))
        # Bind both credentials to this user and token, independent of the primary password.
        root = bytes.fromhex(derive(secret,key))
        hpass, tpass = derive(root,'hy'),derive(root,'tuic')
        uid = str(uuid.UUID(hex=derive(root,'uuid')[:32],version=4))
        hy['users'].append(dict(name=name,password=hpass))
        tu['users'].append(dict(name=name,uuid=uid,password=tpass))
        common=f'sni={g.HOST}&alpn=h3'
        links[key]=[
            f'hysteria2://{hpass}@{g.IP}:{HY}/?{common}&insecure=0&obfs=salamander&obfs-password={obfs}#'+quote(TITLES[0],safe=''),
            f'tuic://{uid}:{tpass}@{g.IP}:{TUIC}?{common}&congestion_control=bbr&udp_relay_mode=native&allow_insecure=0#'+quote(TITLES[1],safe='')]
    require(links, 'NO_ELIGIBLE_ACCOUNTS')
    rules.append(dict(action='reject',method='drop'))
    return dict(log=dict(disabled=True),inbounds=[hy,tu],outbounds=outs,route=dict(rules=rules)),links


def current(g):
    cfg,links=g.current()
    return build(g,cfg,links,(g.APP/'secret').read_bytes())


def patch(g, text):
    require(g.HOOK in text and text.count(g.ANCHOR)==1, 'PRIMARY_SUBSCRIPTION_HOOK_REQUIRED')
    if HOOK in text:
        require(text.count(HOOK)==1,'DUPLICATE_EXTRA')
        return text
    require('# LastVN Gaming extra' not in text,'CUSTOM_SUBSCRIPTION_HOOK')
    return text.replace(g.ANCHOR,HOOK+g.ANCHOR)


def replace_sub(g, before, after):
    if before==after:
        return
    compile(after,str(g.SUB),'exec')
    mode=g.SUB.stat().st_mode & 0o777
    require(g.SUB.read_text()==before,'SUB_CHANGED')
    g.save(g.SUB,after.encode(),mode)
    try:
        g.restart_sub()
    except BaseException:
        g.save(g.SUB,before.encode(),mode)
        g.restart_sub()
        raise


def digest(path):
    with path.open('rb') as src:
        return hashlib.file_digest(src,'sha256').hexdigest()


def binary(g):
    require(platform.machine()=='x86_64','LINUX_AMD64_REQUIRED')
    require(not BIN.is_symlink(),'BINARY_CONFLICT')
    if BIN.exists():
        require(BIN.stat().st_uid==0 and digest(BIN)==BINARY_HASH
                and (g.APP/'extra-binary.sha256').read_text()==BINARY_HASH,'BINARY_CONFLICT')
        return False
    BIN.parent.mkdir(mode=0o755,parents=True,exist_ok=True)
    require(not BIN.parent.is_symlink() and BIN.parent.stat().st_uid==0
            and not BIN.parent.stat().st_mode & 0o022,'UNSAFE_BIN_DIRECTORY')
    with tempfile.TemporaryDirectory(dir=g.APP) as tmp:
        archive=Path(tmp)/'release.tar.gz'
        sp.run(['curl','-fsSL','--proto','=https','--proto-redir','=https','--retry','2',
                '--max-time','120',URL,'-o',str(archive)],check=True)
        require(digest(archive)==ARCHIVE_HASH,'WRONG_RELEASE')
        with tarfile.open(archive,'r:gz') as tar:
            member=tar.getmember(PACKAGE+'/sing-box')
            require(member.isfile(),'INVALID_BINARY')
            data=tar.extractfile(member).read()
        require(hashlib.sha256(data).hexdigest()==BINARY_HASH,'WRONG_BINARY')
        g.save(g.APP/'extra-binary.sha256',BINARY_HASH.encode())
        g.save(BIN,data,0o755)
    return True


def listener(g):
    pid=sp.check_output(['systemctl','show','-p','MainPID','--value',EDGE],text=True,timeout=4).strip()
    if not pid.isdigit() or pid=='0':
        return False
    for port in (HY,TUIC):
        rows=sp.check_output(['ss','-Hlunp',f'sport = :{port}'],text=True,timeout=4)
        if not any(f'pid={pid},' in r and f'{g.IP}:{port}' in r for r in rows.splitlines()):
            return False
    return True


def validate(path):
    require(path.stat().st_size < 1000000,'CONFIG_TOO_LARGE')
    sp.run([str(BIN),'check','-c',str(path)],check=True,timeout=15,
           stdout=sp.DEVNULL,stderr=sp.DEVNULL)


def sync(g):
    previous=None
    while True:
        try:
            cfg,links=current(g)
            payload=json.dumps(cfg,sort_keys=True).encode()
            if payload!=previous or not g.active(EDGE) or not g.LINKS.exists():
                g.LINKS.unlink(missing_ok=True)
                g.save(g.CONFIG,payload)
                validate(g.CONFIG)
                g.system('restart',EDGE)
                for _ in range(24):
                    time.sleep(.25)
                    if listener(g):
                        break
                else:
                    raise RuntimeError('LISTEN_FAILED')
                g.save(g.LINKS,json.dumps(links).encode())
                previous=payload
                print('GAMING_EXTRA_READY',len(links),flush=True)
            else:
                os.utime(g.LINKS,None)
        except Exception as exc:
            g.LINKS.unlink(missing_ok=True)
            if previous is not None or g.active(EDGE):
                g.system('stop',EDGE)
            previous=None
            print('GAMING_EXTRA_PAUSED',str(exc) if isinstance(exc,RuntimeError) else type(exc).__name__,flush=True)
        time.sleep(5)


def ready(g):
    return (g.active(SYNC) and g.LINKS.exists()
            and 0 <= time.time()-g.LINKS.stat().st_mtime < 30 and listener(g))


def install(g,undo):
    require(Path('/etc/lastvn-central-de').is_file(),'DE_ONLY')
    require(g.SUB.is_file() and not g.SUB.is_symlink() and g.SUB.stat().st_uid==0,'UNKNOWN_SUB')
    before=g.SUB.read_text()
    for name,body in UNITS.items():
        path=g.UNIT/name
        require(not path.is_symlink() and (not path.exists() or path.read_text()==body),'UNIT_CONFLICT')
        if not path.exists():
            state=sp.run(['systemctl','show','-p','LoadState','--value',name],
                         text=True,stdout=sp.PIPE,timeout=5).stdout.strip()
            require(state=='not-found','FOREIGN_UNIT')
    if undo:
        require(SCRIPT.is_file() and SCRIPT.read_bytes()==Path(__file__).read_bytes(),'UNKNOWN_INSTALL')
        replace_sub(g,before,before.replace(HOOK,''))
        g.remove_units()
        marker=g.APP/'extra-binary.sha256'
        if (BIN.is_file() and not BIN.is_symlink() and marker.is_file()
                and marker.read_text()==BINARY_HASH and digest(BIN)==BINARY_HASH):
            BIN.unlink()
            marker.unlink()
        print('GAMING_EXTRA_REMOVED')
        return
    after=patch(g,before)
    compile(after,str(g.SUB),'exec')
    require(g.active(PRIMARY) and g.active(g.CG) and g.active('lastos-limits'),'PRIMARY_NOT_READY')
    if all((g.UNIT/u).exists() for u in UNITS) and ready(g):
        replace_sub(g,before,after)
        print('GAMING_EXTRA_ACTIVE')
        return
    require(not any((g.UNIT/u).exists() for u in UNITS),'ROLLBACK_EXTRA_FIRST')
    for port in (HY,TUIC):
        require(not sp.check_output(['ss','-Huan',f'sport = :{port}']).strip(),f'UDP_{port}_BUSY')
    cfg,links=current(g)
    created=binary(g)
    touched=False
    try:
        with tempfile.TemporaryDirectory(dir=g.APP) as tmp:
            test=Path(tmp)/'server.json'
            g.save(test,json.dumps(cfg).encode())
            validate(test)
        backup=Path(tempfile.mkdtemp(prefix='lastvn-gaming-extra-',dir='/root'))
        g.save(backup/g.SUB.name,before.encode(),g.SUB.stat().st_mode & 0o777)
        print('BACKUP',backup)
        g.save(SCRIPT,Path(__file__).read_bytes())
        touched=True
        for unit,body in UNITS.items():
            g.save(g.UNIT/unit,body.encode(),0o644)
        g.system('daemon-reload')
        sp.run(['systemd-analyze','verify',*(str(g.UNIT/unit) for unit in UNITS)],check=True,timeout=30)
        g.system('enable','--now',SYNC)
        for _ in range(60):
            time.sleep(.3)
            if ready(g):
                break
        else:
            sp.run(['journalctl','-u',SYNC,'-n','6','--no-pager'])
            raise RuntimeError('GAMING_EXTRA_START_FAILED')
        replace_sub(g,before,after)
    except BaseException:
        if touched:
            g.remove_units()
        if created:
            BIN.unlink(missing_ok=True)
            (g.APP/'extra-binary.sha256').unlink(missing_ok=True)
        raise
    print('GAMING_EXTRA_ACTIVE UDP',HY,TUIC,'accounts',len(links))


if __name__=='__main__':
    require(os.geteuid()==0,'ROOT_REQUIRED')
    gaming=variant()
    if sys.argv[1:]==['sync']:
        sync(gaming)
    elif sys.argv[1:] in (['apply'],['rollback']):
        with open('/run/lock/lastos-admin.lock','a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            install(gaming,sys.argv[1]=='rollback')
    else:
        sys.exit('gaming_extra.py apply|rollback')
