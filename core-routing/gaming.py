"""LastVN DE: native Hysteria 2 listener, routed through existing account meters."""
import base64
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess as sp
import sys
import tempfile
import time
from urllib.parse import quote

IP, PORT, HOST = '92.243.74.67', 19460, 'lastvn.ru'
TITLE = '🇩🇪 LastVN |  Gaming 🎮 - TRUE 1,5 Gbit/s'
APP = Path('/opt/lastvn-gaming')
RUN = Path('/run/lastvn-gaming')
SUB = Path('/usr/local/sbin/lastos-subscriptions')
XRAY = '/usr/local/bin/xray'
CERT = Path('/etc/letsencrypt/live/lastvn-ru')
UNIT = Path('/etc/systemd/system')
SYNC = 'lastvn-gaming-sync.service'
EDGE = 'xray-lastvn-gaming.service'
LINKS = RUN/'links.json'
CONFIG = RUN/'server.json'
CG = 'lastvn-subscription'
MARK = '# LastVN gaming v1'
ANCHOR = '        metadata = app_metadata(nick, used, quota, rate,'
HOOK = '''        # LastVN gaming v1
        if CENTRAL_DE and not split:
            try:
                import hashlib as gaming_hash
                import time as gaming_clock
                gaming_path = Path('/run/lastvn-gaming/links.json')
                if 0 <= gaming_clock.time()-gaming_path.stat().st_mtime < 30:
                    gaming_key = gaming_hash.sha256((nick+'\\0'+token).encode()).hexdigest()
                    gaming_link = json.loads(gaming_path.read_bytes()).get(gaming_key)
                    if gaming_link and gaming_link.startswith('hysteria2://'):
                        gaming_lines = decoded_profiles(profile.strip())
                        if gaming_lines and gaming_link not in gaming_lines:
                            gaming_lines.insert(1, gaming_link)
                            profile = base64.b64encode('\\n'.join(gaming_lines).encode())
            except (OSError, ValueError, TypeError, AttributeError):
                pass
'''
UNITS = {SYNC: """[Unit]
Description=LastVN Gaming credential sync
After=network-online.target lastos-limits.service
[Service]
RuntimeDirectory=lastvn-gaming
RuntimeDirectoryMode=0700
ExecStart=/usr/bin/python3 -IB /opt/lastvn-gaming/gaming.py sync
ExecStopPost=/usr/bin/systemctl --no-block stop xray-lastvn-gaming.service
Restart=on-failure
RestartSec=5
UMask=0077
ProtectSystem=strict
ProtectHome=true
NoNewPrivileges=true
[Install]
WantedBy=multi-user.target
""", EDGE: """[Unit]
Description=LastVN Gaming Hysteria 2
After=network.target
[Service]
DynamicUser=yes
LoadCredential=server.json:/run/lastvn-gaming/server.json
ExecStart=/usr/local/bin/xray run -c %d/server.json
Restart=on-failure
RestartSec=3
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
NoNewPrivileges=true
LimitNOFILE=65536
"""}


def check(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def system(*args):
    sp.run(['systemctl',*args],check=True,timeout=40)


def active(unit):
    return sp.run(['systemctl','is-active','--quiet',unit],timeout=5).returncode==0


def save(path,body,mode=0o600):
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        f=Path(tmp)/'new'
        f.write_bytes(body)
        f.chmod(mode)
        f.replace(path)


def patch(source):
    if HOOK in source:
        return source
    check(MARK not in source and source.count(ANCHOR)==1 and
          'profile = branded_profile(' in source and 'def decoded_profiles(' in source,'UNKNOWN_SUBSCRIPTION_FORMAT')
    result=source.replace(ANCHOR,HOOK+ANCHOR)
    compile(result,str(SUB),'exec')
    return result


def build(accounts,limits,exits,key,cert,private):
    users,links,rules=[],{},[]
    outs=[dict(tag='deny',protocol='blackhole')]
    tags={o.get('tag'):o for o in exits}
    ports=set()
    for name,item in sorted(accounts.items()):
        token=item.get('token','')
        policy=limits.get(name,{})
        if not item.get('active') or policy.get('blocked') or not re.fullmatch('[a-f0-9]{32}',token):
            continue
        tag='lastos-limit-'+name
        out=tags.get(tag)
        if not out:
            continue
        settings=out['settings']
        peer,=settings.get('vnext',[settings])
        port=policy.get('port')
        check(out['protocol']=='vless' and peer.get('address')=='127.0.0.1'
              and port==peer.get('port') and 16100<=port<17100 and port not in ports
              and not out.get('proxySettings') and not out.get('streamSettings',{}).get('sockopt',{}).get('dialerProxy'),
              'INVALID_METER_ROUTE')
        ports.add(port)
        identity=(name+'\0'+token).encode()
        auth=hmac.new(key,identity,hashlib.sha256).hexdigest()
        users.append(dict(email=name,auth=auth))
        outs.append(out)
        rules.append(dict(type='field',user=[name],outboundTag=tag))
        links[hashlib.sha256(identity).hexdigest()]=(
            f'hysteria2://{auth}@{IP}:{PORT}/?sni={HOST}&alpn=h3&insecure=0#'+quote(TITLE,safe=''))
    stream=dict(network='hysteria',security='tls',hysteriaSettings=dict(version=2),
                tlsSettings=dict(alpn=['h3'],certificates=[dict(certificate=cert.splitlines(),key=private.splitlines())]),
                finalmask=dict(quicParams=dict(congestion='bbr',bbrProfile='standard',brutalDown='1500 mbps')))
    inbound=dict(tag='gaming',listen=IP,port=PORT,protocol='hysteria',
                 settings=dict(version=2,clients=users),streamSettings=stream)
    return dict(log=dict(loglevel='warning',access='none'),inbounds=[inbound],outbounds=outs,
                routing=dict(domainStrategy='AsIs',rules=rules)),links


def current():
    snap=Path('/run/lastvn-data/accounts.json')
    check(0<=time.time()-snap.stat().st_mtime<30,'STALE_ACCOUNTS')
    accounts=json.loads(snap.read_bytes())
    # Check live token, expiry and meter ownership, including recently revoked accounts.
    tokens=dict(line.split() for line in Path('/usr/local/etc/xray/lastvn.tokens').read_text().splitlines() if line.strip())
    expiry=Path('/etc/lastvn-expiry.json')
    deadlines=json.loads(expiry.read_bytes()) if expiry.exists() else {}
    for name,item in accounts.items():
        token=item.get('token','')
        until=deadlines.get(hashlib.sha256(token.encode()).hexdigest(),sys.maxsize)
        if tokens.get(name)!=token or type(until)!=int or time.time()>=until:
            item['active']=False
    return build(accounts,json.loads(Path('/etc/lastos-limits.json').read_bytes()),
                 json.loads(Path('/usr/local/etc/xray/config.json').read_bytes())['outbounds'],
                 (APP/'secret').read_bytes(),(CERT/'fullchain.pem').read_text(),(CERT/'privkey.pem').read_text())


def listening():
    pid=sp.check_output(['systemctl','show','-p','MainPID','--value',EDGE],text=True,timeout=4).strip()
    rows=sp.check_output(['ss','-Hlunp',f'sport = :{PORT}'],text=True,timeout=4)
    return pid.isdigit() and pid!='0' and any(f'pid={pid},' in r and f'{IP}:{PORT}' in r for r in rows.splitlines())


def sync():
    previous=None
    while True:
        try:
            cfg,links=current()
            if not links:
                raise RuntimeError('NO_ELIGIBLE_ACCOUNTS')
            payload=json.dumps(cfg,sort_keys=True).encode()
            if previous!=payload or not active(EDGE):
                LINKS.unlink(missing_ok=True)
                save(CONFIG,payload)
                sp.run([XRAY,'run','-test','-c',str(CONFIG)],check=True,timeout=10,
                       stdout=sp.DEVNULL,stderr=sp.DEVNULL)
                system('restart',EDGE)
                for _ in range(20):
                    time.sleep(.25)
                    if listening():
                        break
                else:
                    raise RuntimeError('UDP_LISTENER_FAILED')
                save(LINKS,json.dumps(links).encode())
                previous=payload
                print('GAMING_READY',len(links),flush=True)
            else:
                os.utime(LINKS,None)
        except Exception as exc:
            LINKS.unlink(missing_ok=True)
            if previous is not None or active(EDGE):
                system('stop',EDGE)
            previous=None
            print('GAMING_PAUSED',str(exc) if isinstance(exc,RuntimeError) else type(exc).__name__,flush=True)
        time.sleep(5)


def restart_sub():
    system('restart',CG)
    for _ in range(40):
        try:
            with socket.socket(socket.AF_UNIX) as s:
                s.settimeout(1)
                s.connect('/run/lastvn-subscription/http.sock')
            if active(CG):
                return
        except OSError:
            pass
        time.sleep(.2)
    raise RuntimeError('SUBSCRIPTION_UNAVAILABLE')


def remove_units():
    if (UNIT/SYNC).exists():
        system('disable','--now',SYNC)
    if (UNIT/EDGE).exists():
        system('stop',EDGE)
    for name in UNITS:
        (UNIT/name).unlink(missing_ok=True)
    system('daemon-reload')


V1='73f04e06d4dad5986c53e8896fe69557271e4de0eaeabe03f6c2bfa10ba28ec9'


def speed_update(undo):
    script=APP/'gaming.py'
    backup=APP/'gaming-v1.py'
    check(script.is_file() and not script.is_symlink() and script.stat().st_uid==0,'INSTALL_GAMING_FIRST')
    check(all((UNIT/name).read_text()==body for name,body in UNITS.items()),'CUSTOM_UNITS')
    old=script.read_bytes()
    new=Path(__file__).read_bytes()
    v1=hashlib.sha256(old).hexdigest()==V1
    check(v1 or old==new,'CUSTOM_GAMING')
    if undo:
        if v1:
            return
        new=backup.read_bytes()
        check(hashlib.sha256(new).hexdigest()==V1,'INVALID_BACKUP')
    elif v1:
        check(active(SYNC) and listening(),'GAMING_NOT_RUNNING')
        cfg,links=current()
        check(links,'NO_ACCOUNTS')
        with tempfile.TemporaryDirectory(dir=APP) as tmp:
            test=Path(tmp)/'server.json'
            save(test,json.dumps(cfg).encode())
            sp.run([XRAY,'run','-test','-c',str(test)],check=True,timeout=10,
                   stdout=sp.DEVNULL,stderr=sp.DEVNULL)
        save(backup,old)
    if new!=old:
        try:
            save(script,new)
            system('restart',SYNC)
            for _ in range(60):
                time.sleep(.3)
                if active(SYNC) and LINKS.exists() and listening():
                    params=json.loads(CONFIG.read_bytes())['inbounds'][0]['streamSettings']['finalmask']['quicParams']
                    if params['congestion']==('brutal' if undo else 'bbr'):
                        break
            else:
                raise RuntimeError('GAMING_UPDATE_FAILED')
        except BaseException:
            save(script,old)
            system('restart',SYNC)
            raise
    check(active(SYNC) and listening(),'GAMING_NOT_RUNNING')
    print('GAMING_RESTORED' if undo else 'GAMING_BBR_ACTIVE')
    try:
        cap=json.loads(Path('/etc/lastos-limits.json').read_bytes())['mama_test']['mbps']
        hq=json.loads(Path('/etc/lastvn-hq.json').read_bytes())
        print('mama_test Mbps',cap or 'uncapped','HQ PIR',hq['pir'],'pool',hq['pool'])
    except (OSError,ValueError,TypeError,KeyError):
        print('QOS_LIMIT_UNKNOWN')


def install(action):
    check(Path('/etc/lastvn-central-de').is_file(),'DE_ONLY')
    check(SUB.is_file() and not SUB.is_symlink() and SUB.stat().st_uid==0,'UNKNOWN_SUB')
    source=SUB.read_text()
    mode=SUB.stat().st_mode & 0o777
    for name,body in UNITS.items():
        path=UNIT/name
        check(not path.is_symlink() and (not path.exists() or path.read_text()==body),'UNIT_CONFLICT')
    if action in ('speed','restore-speed'):
        return speed_update(action=='restore-speed')
    if action=='rollback':
        check((APP/'gaming.py').exists(),'NOT_INSTALLED')
        if HOOK in source:
            clean=source.replace(HOOK,'')
            compile(clean,str(SUB),'exec')
            save(SUB,clean.encode(),mode)
            restart_sub()
        remove_units()
        print('GAMING_REMOVED')
        return
    updated=patch(source)
    if active(SYNC):
        check(listening() and LINKS.exists() and HOOK in source,'INCOMPLETE_INSTALL')
        print('GAMING_ALREADY_ACTIVE')
        return
    check(all(not (UNIT/u).exists() for u in UNITS),'ROLLBACK_FIRST')
    check(active(CG) and active('lastos-limits'),'DE_SERVICES_DOWN')
    check(not sp.check_output(['ss','-Hlun',f'sport = :{PORT}']).strip(),'UDP_PORT_BUSY')
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(CERT/'fullchain.pem',CERT/'privkey.pem')
    sp.run(['openssl','x509','-in',str(CERT/'fullchain.pem'),'-noout','-checkend','0'],check=True)
    APP.mkdir(mode=0o700,exist_ok=True)
    check(not APP.is_symlink() and APP.stat().st_uid==0,'UNSAFE_DIRECTORY')
    APP.chmod(0o700)
    if not (APP/'secret').exists():
        save(APP/'secret',secrets.token_bytes(32))
    check(len((APP/'secret').read_bytes())==32,'BAD_SECRET')
    cfg,links=current()
    check(links,'NO_ELIGIBLE_ACCOUNTS')
    check(len(json.dumps(cfg).encode())<1000000,'CONFIG_TOO_LARGE')
    save(APP/'gaming.py',Path(__file__).read_bytes())
    backup=Path(tempfile.mkdtemp(prefix='lastvn-gaming-',dir='/root'))
    save(backup/SUB.name,source.encode(),mode)
    print('BACKUP',backup)
    changed=False
    try:
        for name,body in UNITS.items():
            save(UNIT/name,body.encode(),0o644)
        system('daemon-reload')
        system('enable','--now',SYNC)
        for _ in range(60):
            time.sleep(.3)
            if LINKS.exists() and listening():
                break
        else:
            sp.run(['journalctl','-u',SYNC,'-n','6','--no-pager'])
            raise RuntimeError('GAMING_START_FAILED')
        if updated!=source:
            check(SUB.read_text()==source,'SUB_CHANGED')
            save(SUB,updated.encode(),mode)
            changed=True
            restart_sub()
        check(active(SYNC) and listening() and LINKS.exists(),'GAMING_DOWN')
    except BaseException:
        try:
            if changed:
                save(SUB,source.encode(),mode)
                restart_sub()
        finally:
            remove_units()
        raise
    print('GAMING_ACTIVE UDP',PORT,'accounts',len(links))


if __name__=='__main__':
    check(os.geteuid()==0,'ROOT_REQUIRED')
    if sys.argv[1:]==['sync']:
        sync()
    elif sys.argv[1:] in (['apply'],['rollback'],['speed'],['restore-speed']):
        with open('/run/lock/lastos-admin.lock','a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            install(sys.argv[1])
    else:
        sys.exit('gaming.py apply|rollback|speed|restore-speed')
