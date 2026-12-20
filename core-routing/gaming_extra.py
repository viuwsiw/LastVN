"""Deploy Salamander and AmneziaWG 2.0 and retire older Gaming services."""
import fcntl, base64, functools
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
SCRIPT = BASE.with_name('salamander.py')
HY = 19461
TITLE = '🇩🇪 LastVN |  Gaming SALAMANDER 🎮 - TRUE 1,5 Gbit/s'
PACKAGE = 'sing-box-1.14.10-linux-amd64'
URL = f'https://github.com/SagerNet/sing-box/releases/download/v1.14.10/{PACKAGE}.tar.gz'
ARCHIVE_HASH = '735c69efe07748af75f29ab5cb6c75b233980cc8591cb8439b037e2d1d1d00ef'
BINARY_HASH = 'ad30edb02d7341fdadc7ec9d84e4a31206a001c6a6f99347bac3c3d1a18de39a'
BIN = Path('/usr/local/lib/lastvn-gaming')/PACKAGE
RUN = Path('/run/lastvn-salamander')
SYNC = 'lastvn-salamander-sync.service'
EDGE = 'hysteria-lastvn-salamander.service'
UNITS = {SYNC: f"""[Unit]
Description=LastVN Gaming Salamander account sync
After=network-online.target lastos-limits.service
[Service]
RuntimeDirectory=lastvn-salamander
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
WantedBy=multi-user.target
""", EDGE: f"""[Unit]
Description=LastVN Gaming Salamander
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
HOOK = r'''        # LastVN Salamander v1
        if CENTRAL_DE and not split:
            try:
                import hashlib as gaming_hash
                import time as gaming_clock
                gaming_path = Path('/run/lastvn-salamander/links.json')
                if 0 <= gaming_clock.time()-gaming_path.stat().st_mtime < 30:
                    gaming_key = gaming_hash.sha256((nick+'\0'+token).encode()).hexdigest()
                    gaming_link = json.loads(gaming_path.read_bytes()).get(gaming_key)
                    if (isinstance(gaming_link,list) and len(gaming_link)==2 and
                            gaming_link[0].startswith('hysteria2://') and gaming_link[1].startswith('amneziawg://')):
                        gaming_lines = decoded_profiles(profile.strip())
                        if gaming_lines:
                            gaming_lines[1:1]=[v for v in gaming_link if v not in gaming_lines]
                            profile = base64.b64encode('\n'.join(gaming_lines).encode())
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
              obfs=dict(type='salamander',password=obfs),users=[],ignore_client_bandwidth=True,bbr_profile="aggressive")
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
        # Preserve the original Salamander credential and obfuscation password.
        root = bytes.fromhex(derive(secret,key))
        hpass = derive(root,'hy')
        hy['users'].append(dict(name=name,password=hpass))
        common=f'sni={g.HOST}&alpn=h3'
        links[key]=(f'hysteria2://{hpass}@{g.IP}:{HY}/?{common}&insecure=0'
                    f'&obfs=salamander&obfs-password={obfs}#'+quote(TITLE,safe=''))
    require(links, 'NO_ELIGIBLE_ACCOUNTS')
    rules.append(dict(action='reject',method='drop'))
    return dict(log=dict(disabled=True),inbounds=[hy],outbounds=outs,route=dict(rules=rules)),links


WG_TITLE = '🇩🇪 LastVN |  Gaming WG 2.0 🎮 - TRUE 1,5 Gbit/s'
WG_PORT = 19463
WG = 'hysteria-lastvn-awg.service'
WG_BIN = BIN.with_name('lastvn-awg-v2')
UNITS[WG] = f"""[Unit]
Description=LastVN AmneziaWG 2.0 metered gateway
After=network.target
PartOf={SYNC}
[Service]
DynamicUser=yes
LoadCredential=awg.json:{RUN}/awg.json
ExecStart={WG_BIN} %d/awg.json
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
NoNewPrivileges=true
LimitNOFILE=65536
"""
UNITS[SYNC]=UNITS[SYNC].replace('stop '+EDGE,'stop '+EDGE+' '+WG)


@functools.lru_cache(maxsize=2048)
def public(key):
    der=bytes.fromhex('302e020100300506032b656e04220420')+key
    result=sp.check_output(['openssl','pkey','-inform','DER','-pubout','-outform','DER'],input=der,timeout=4)
    require(len(result)==44,'PUBLIC_KEY_FAILED')
    return result[-32:]


def b64(key):
    return base64.b64encode(key).decode()


def awg(g, cfg, links, secret):
    server=bytes.fromhex(derive(secret,'awg-server'))
    params=dict(Jc=4,Jmin=40,Jmax=120,S1=35,S2=53,S3=19,S4=7,
                H1='10000-999999',H2='1000000-1999999',H3='2000000-2999999',H4='3000000-3999999')
    lines=['private_key='+server.hex(),f'listen_port={WG_PORT}']
    lines.extend(f'{k.lower()}={v}' for k,v in params.items())
    settings=''.join(f'{k} = {v}\n' for k,v in params.items())
    routes={}
    require(len(links)==len(cfg['outbounds']),'ACCOUNT_MISMATCH')
    for key,peer in zip(links,cfg['outbounds']):
        private=bytes.fromhex(derive(secret,'awg-peer/'+key))
        ip='10.'+'.'.join(str(i) for i in bytes.fromhex(key[:6]))
        ip6=f'fd76:{key[:4]}:{key[4:8]}::2'
        require(ip not in routes and ip6 not in routes,'ADDRESS_COLLISION')
        routes[ip]=routes[ip6]=dict(Port=str(peer['server_port']),UUID=peer['uuid'])
        lines.extend(['public_key='+public(private).hex(),'allowed_ip='+ip+'/32','allowed_ip='+ip6+'/128'])
        conf=(f'[Interface]\nPrivateKey = {b64(private)}\nAddress = {ip}/32, {ip6}/128\n'
              f'DNS = 1.1.1.1, 9.9.9.9\nMTU = 1280\n{settings}\n[Peer]\n'
              f'PublicKey = {b64(public(server))}\nEndpoint = {g.IP}:{WG_PORT}\n'
              'AllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n')
        uri=base64.urlsafe_b64encode(conf.encode()).decode().rstrip('=')
        links[key]=[links[key],f'amneziawg://{uri}#'+quote(WG_TITLE,safe='')]
    return dict(UAPI='\n'.join(lines)+'\n',Routes=routes)


def current(g):
    cfg,links=g.current()
    secret=(g.APP/'secret').read_bytes()
    sal,pairs=build(g,cfg,links,secret)
    return sal,awg(g,sal,pairs,secret),pairs


def patch(g, text):
    require(text.count(g.ANCHOR)==1, 'UNKNOWN_SUBSCRIPTION')
    alt = (g.HOOK.replace('LastVN gaming v1','LastVN gaming443 v1')
           .replace('/run/lastvn-gaming/', '/run/lastvn-gaming443/')
           .replace('gaming_lines.insert(1,','gaming_lines.insert(2,'))
    for block in (g.HOOK,alt,HOOK):
        text=text.replace(block,'')
    start=text.find('        # LastVN Gaming extra v1')
    if start>=0:
        end=text.index('                pass\n',start)+len('                pass\n')
        old=text[start:end]
        require(hashlib.sha256(old.encode()).hexdigest()==
                '46676099cfd9d985bb6275428ba58cce5cef6cd41fe7c69bc976d55cae152b2b',
                'CUSTOM_EXTRA_HOOK')
        text=text[:start]+text[end:]
    require('/run/lastvn-gaming' not in text and '/run/lastvn-salamander' not in text,
            'CUSTOM_GAMING_HOOK')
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


def build_wg(g,output=WG_BIN):
    import shutil
    sources={
        'go.mod':'ebd00128203831c738e199034a1d7375955176157c80c017ac9ca8c3c85ffd20',
        'go.sum':'c60cfde128c2f6561329f2e4ba4e130b91c71b635a00e41e3b2cfd812deb1644',
        'main.go':'5c74f446f1c201508dbbd4f93f451247e25da2b7a59732c1d65c979745025156'}
    src='https://raw.githubusercontent.com/viuwsiw/LastVN/520605b662365f0f5640d6aa704be6a789236306/core-routing/awg/'
    marker=g.APP/'awg-v2.sha256'
    if output.exists():
        require(not output.is_symlink() and marker.is_file() and digest(output)==marker.read_text(),'AWG_BINARY_CONFLICT')
        return
    require(shutil.disk_usage(g.APP).free>1800000000,'NEED_1.8GB_BUILD_SPACE')
    print('BUILDING_AWG_2',flush=True)
    with tempfile.TemporaryDirectory(dir=g.APP) as temp:
        d=Path(temp)
        def download(url,name,sha):
            sp.run(['curl','-fsSL','--proto','=https','--proto-redir','=https','--retry','2',
                    '--max-time','180',url,'-o',str(d/name)],check=True)
            require(digest(d/name)==sha,'HASH_MISMATCH '+name)
        for k,v in sources.items():
            download(src+k,k,v)
        download('https://go.dev/dl/go1.26.12.linux-amd64.tar.gz','go.tgz',
                 '625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f')
        sp.run(['tar','-xzf','go.tgz'],cwd=d,check=True)
        env=dict(PATH='/usr/bin:/bin',HOME=temp,GOMODCACHE=str(d/'mods'),GOCACHE=str(d/'cache'),
                 GOTOOLCHAIN='local',CGO_ENABLED='0',GOPROXY='https://proxy.golang.org',GOMAXPROCS='2')
        sp.run([str(d/'go/bin/go'),'build','-mod=readonly','-trimpath','-buildvcs=false','-o','awg','.'],
               cwd=d,env=env,timeout=600,check=True)
        g.save(marker,digest(d/'awg').encode())
        g.save(output,(d/'awg').read_bytes(),0o755)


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
    rows=sp.check_output(['ss','-Hlunp',f'sport = :{HY}'],text=True,timeout=4)
    wpid=sp.check_output(['systemctl','show','-p','MainPID','--value',WG],text=True,timeout=4).strip()
    wrows=sp.check_output(['ss','-Hlunp',f'sport = :{WG_PORT}'],text=True,timeout=4)
    if wpid=='0' or f'pid={wpid},' not in wrows:
        return False
    return any(f'pid={pid},' in r and f'{g.IP}:{HY}' in r for r in rows.splitlines())


def validate(path):
    require(path.stat().st_size < 1000000,'CONFIG_TOO_LARGE')
    sp.run([str(BIN),'check','-c',str(path)],check=True,timeout=15,
           stdout=sp.DEVNULL,stderr=sp.DEVNULL)


def sync(g):
    previous=None
    while True:
        try:
            cfg,wg,links=current(g)
            payload=json.dumps(cfg,sort_keys=True).encode()
            wbody=json.dumps(wg,sort_keys=True).encode()
            if (payload,wbody)!=previous or not g.active(EDGE) or not g.active(WG) or not g.LINKS.exists():
                g.LINKS.unlink(missing_ok=True)
                g.save(g.CONFIG,payload)
                validate(g.CONFIG)
                g.save(RUN/'awg.json',wbody)
                g.system('restart',EDGE,WG)
                for _ in range(24):
                    time.sleep(.25)
                    if listener(g):
                        break
                else:
                    raise RuntimeError('LISTEN_FAILED')
                g.save(g.LINKS,json.dumps(links).encode())
                previous=(payload,wbody)
                print('SALAMANDER_READY',len(links),flush=True)
            else:
                os.utime(g.LINKS,None)
        except Exception as exc:
            g.LINKS.unlink(missing_ok=True)
            if previous is not None or g.active(EDGE) or g.active(WG):
                g.system('stop',EDGE,WG)
            previous=None
            print('SALAMANDER_PAUSED',str(exc) if isinstance(exc,RuntimeError) else type(exc).__name__,flush=True)
        time.sleep(5)


def ready(g):
    return (g.active(SYNC) and g.LINKS.exists()
            and 0 <= time.time()-g.LINKS.stat().st_mtime < 30 and listener(g))


# Pinned unit contents from the three previous releases. Never stop a foreign
# listener just because it happens to use one of the same ports.
OLD = {
    'lastvn-gaming-extra-sync.service':'3d5d67ca4476c921319acea74c42740055b79f30d6267a9f364c3d46237a1417',
    'hysteria-lastvn-extra.service':'da61ff5d3b2e4ce178f6ce15f5de522bbc5bcf8286cd36574d18fd0480f25885',
    'lastvn-gaming443-sync.service':'89b1a4e31b1621804c3605e81f4f608a8ddadf3731a52aa9f7e13875c502997c',
    'xray-lastvn-gaming443.service':'cf61e7272b2e55800ce743c6815716d6c1e7c77f4beae2f73d025e179c09fbbe',
    'lastvn-gaming-sync.service':'6cb767108e728869200259a9590d4f55cdf3a9f3f6c1bbc03501a62f938e9620',
    'xray-lastvn-gaming.service':'61f3386cc801356b58fecfe85bd9c503e98ca19025914f22aeaf3aed3a20c09d',
}
STATE=BASE.with_name('salamander-state.json')


def inspect_units(g):
    old=[]
    for name in (*OLD,*UNITS):
        path=g.UNIT/name
        require(not path.is_symlink(),'UNIT_SYMLINK '+name)
        if path.exists():
            if name in OLD:
                require(digest(path)==OLD[name],'CUSTOM_UNIT '+name)
                old.append(name)
            else:
                require(path.read_text()==UNITS[name],'CUSTOM_UNIT '+name)
            require(not sp.check_output(['systemctl','show','-p','DropInPaths','--value',name]).strip(),
                    'CUSTOM_DROPIN '+name)
        else:
            state=sp.run(['systemctl','show','-p','LoadState','--value',name],
                         text=True,stdout=sp.PIPE,timeout=5).stdout.strip()
            require(state=='not-found','FOREIGN_UNIT '+name)
    return old


def retire(g, names):
    for name in names:
        if name.endswith('-sync.service'):
            g.system('disable','--now',name)
        else:
            g.system('stop',name)
    for name in names:
        require(not g.active(name),'STILL_RUNNING '+name)
        require(digest(g.UNIT/name)==OLD[name],'UNIT_CHANGED '+name)
    for name in names:
        (g.UNIT/name).unlink()
    g.system('daemon-reload')


def restore(g,state):
    backup=Path(state['backup'])
    before=(backup/g.SUB.name).read_text()
    actual=g.SUB.read_text()
    require(actual in (before,patch(g,before)),'SUB_CHANGED_SINCE_MIGRATION')
    for name in state['units']:
        require(digest(backup/name)==OLD[name],'DAMAGED_BACKUP')
    if any((g.UNIT/u).exists() for u in UNITS):
        if (g.UNIT/WG).exists():
            g.system('stop',WG)
        g.remove_units()
    for name in state['units']:
        g.save(g.UNIT/name,(backup/name).read_bytes(),0o644)
    g.system('daemon-reload')
    for name in reversed(state['enabled']):
        g.system('enable',name)
    for name in reversed(state['running']):
        if name.endswith('-sync.service'):
            g.system('start',name)
    replace_sub(g,actual,before)
    STATE.unlink(missing_ok=True)
    print('PREVIOUS_GAMING_RESTORED')


def install(g,undo):
    require(Path('/etc/lastvn-central-de').is_file(),'DE_ONLY')
    require(g.SUB.is_file() and not g.SUB.is_symlink() and g.SUB.stat().st_uid==0,'UNKNOWN_SUB')
    old=inspect_units(g)
    if undo:
        require(STATE.is_file(),'NO_MIGRATION')
        restore(g,json.loads(STATE.read_bytes()))
        return
    before=g.SUB.read_text()
    after=patch(g,before)
    compile(after,str(g.SUB),'exec')
    if not old and ready(g):
        replace_sub(g,before,after)
        print('GAMING_PAIR_ACTIVE UDP',HY,WG_PORT)
        return
    require(not STATE.exists() and not any((g.UNIT/u).exists() for u in UNITS),'CHECK_PREVIOUS_MIGRATION')
    require(g.active(g.CG) and g.active('lastos-limits'),'DE_SERVICES_NOT_READY')
    cfg,wg,links=current(g)
    require(not sp.check_output(['ss','-Huan',f'sport = :{WG_PORT}']).strip(),'AWG_PORT_BUSY')
    binary(g)
    build_wg(g)
    with tempfile.TemporaryDirectory(dir=g.APP) as tmp:
        test=Path(tmp)/'server.json'
        g.save(test,json.dumps(cfg).encode())
        validate(test)
        for unit,body in UNITS.items():
            (Path(tmp)/unit).write_text(body)
        sp.run(['systemd-analyze','verify',*(str(Path(tmp)/u) for u in UNITS)],check=True,timeout=30)
    backup=Path(tempfile.mkdtemp(prefix='lastvn-before-salamander-',dir='/root'))
    g.save(backup/g.SUB.name,before.encode())
    for name in old:
        g.save(backup/name,(g.UNIT/name).read_bytes())
    state=dict(backup=str(backup),units=old,running=[u for u in old if g.active(u)],
               enabled=[u for u in old if u.endswith('-sync.service') and
                        sp.run(['systemctl','is-enabled','--quiet',u],timeout=5).returncode==0])
    print('BACKUP',backup,flush=True)
    g.save(SCRIPT,Path(__file__).read_bytes())
    g.save(STATE,json.dumps(state).encode())
    try:
        # Only the previous two-protocol service shares UDP/19461.
        shared=[u for u in old if '-extra' in u]
        retire(g,shared)
        require(not sp.check_output(['ss','-Huan',f'sport = :{HY}']).strip(),'UDP_19461_BUSY')
        for name,body in UNITS.items():
            g.save(g.UNIT/name,body.encode(),0o644)
        g.system('daemon-reload')
        g.system('enable','--now',SYNC)
        for _ in range(60):
            time.sleep(.3)
            if ready(g):
                break
        else:
            raise RuntimeError('SALAMANDER_START_FAILED')
        replace_sub(g,before,after)
        retire(g,[u for u in old if u not in shared])
        require(ready(g) and g.active(g.CG) and g.SUB.read_text()==after,'MIGRATION_INCOMPLETE')
    except BaseException:
        restore(g,state)
        raise
    print('GAMING_PAIR_ACTIVE UDP',HY,WG_PORT,'accounts',len(links))


def speed(g,undo):
    from types import SimpleNamespace
    original='2e56e742608c18d479d0c4225e4d94db43d1e08c0282e1d7ac41cbe0c4968e87'
    backup=g.APP/'before-speed'
    marker=g.APP/'awg-v2.sha256'
    new=Path(__file__).read_bytes()
    require(not SCRIPT.is_symlink() and not WG_BIN.is_symlink(),'CUSTOM_PATH')
    require(all((g.UNIT/u).read_text()==body for u,body in UNITS.items()),'CUSTOM_UNITS')
    if not undo and SCRIPT.read_bytes()==new and ready(g):
        print('GAMING_SPEED_ACTIVE')
        return
    if undo:
        require(digest(backup/'script')==original and digest(backup/'awg')==(backup/'hash').read_text(),'BAD_BACKUP')
        require(SCRIPT.read_bytes()==new or digest(SCRIPT)==original,'CUSTOM_SCRIPT')
        target=(backup/'script').read_bytes()
        executable=(backup/'awg').read_bytes()
    else:
        require(digest(SCRIPT)==original and digest(WG_BIN)==marker.read_text(),'CUSTOM_BUILD')
        require(ready(g),'GAMING_NOT_ACTIVE')
        with tempfile.TemporaryDirectory(dir=g.APP) as temp:
            d=Path(temp)
            cfg,_,_=current(g)
            g.save(d/'server.json',json.dumps(cfg).encode())
            validate(d/'server.json')
            build_wg(SimpleNamespace(APP=d,save=g.save),d/'awg-fast')
            executable=(d/'awg-fast').read_bytes()
        target=new
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        old=SCRIPT.read_bytes()
        prior=WG_BIN.read_bytes()
        if not undo:
            require(hashlib.sha256(old).hexdigest()==original and digest(WG_BIN)==marker.read_text() and ready(g),'STATE_CHANGED')
            backup.mkdir(exist_ok=True,mode=0o700)
            g.save(backup/'script',old)
            g.save(backup/'awg',prior)
            g.save(backup/'hash',marker.read_bytes())
        def activate(script,binary):
            g.system('stop',SYNC)
            g.system('stop',EDGE,WG)
            g.save(WG_BIN,binary,0o755)
            g.save(marker,hashlib.sha256(binary).hexdigest().encode())
            g.save(SCRIPT,script)
            g.system('start',SYNC)
            for _ in range(60):
                time.sleep(.3)
                if ready(g):
                    return
            raise RuntimeError('START_FAILED')
        try:
            activate(target,executable)
        except BaseException:
            activate(old,prior)
            raise
        print('GAMING_SPEED_RESTORED' if undo else 'GAMING_SPEED_ACTIVE')


if __name__=='__main__':
    require(os.geteuid()==0,'ROOT_REQUIRED')
    gaming=variant()
    if sys.argv[1:]==['sync']:
        sync(gaming)
    elif sys.argv[1:] in (['speed'],['restore-speed']):
        speed(gaming,sys.argv[1]=='restore-speed')
    elif sys.argv[1:] in (['apply'],['rollback']):
        with open('/run/lock/lastos-admin.lock','a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            install(gaming,sys.argv[1]=='rollback')
    else:
        sys.exit('salamander.py apply|rollback')
