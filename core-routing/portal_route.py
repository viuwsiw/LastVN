"""DE only. Pin the portal to the existing TLS virtual host, after account meters."""
import fcntl
import json
import os
import re
from pathlib import Path
import secrets
import socket
import subprocess as sp
import sys
import tempfile
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
import de_dual as de

TAG='lastvn-portal-tls'
OUT={'tag':TAG,'protocol':'freedom','settings':{'redirect':'127.0.0.1:29444','proxyProtocol':2}}
RULE={'type':'field','network':'tcp','port':'443','domain':['full:lastvn.ru'],'outboundTag':TAG}
ALT_TAG='lastvn-portal-19443'
ALT_RULE=dict(RULE,port='19443',outboundTag=ALT_TAG)
# The public Nginx listener expects regular TLS, without a PROXY preamble.
ALT_OUT={'tag':ALT_TAG,'protocol':'freedom','settings':{'redirect':'127.0.0.1:19443'}}
WEB_NAMES=['full:lastvn.ru','full:www.lastvn.ru']
WEB_RULES=[dict(r,domain=WEB_NAMES) for r in (RULE,ALT_RULE)]
WEB_IPV4 = "83.141.87.71"
# Only TLS to the dedicated public address. Never target a whole FakeDNS pool,
# the shared IPv6 addresses, or a VPN listener.
WEB_IP_RULES = [
    dict(type="field", network="tcp", port=r["port"], ip=[WEB_IPV4+"/32"],
         outboundTag=r["outboundTag"])
    for r in WEB_RULES
]
WEB_DIRECT=dict(type='field',domain=WEB_NAMES,network='tcp,udp',port='80,443,19443',outboundTag='direct')
GEN=Path('/usr/local/sbin/lastos-limits')
BACK=Path('/root/lastvn-portal-route')
FILES=(*de.UNITS,GEN)
PAGE=Path('/opt/lastvn-portal/index.html')


def configure(cfg):
    rules=cfg['routing']['rules']
    outs=cfg['outbounds']
    if not any(r.get('outboundTag')=='ru-v4' and 'domain:ru' in r.get('domain',[]) for r in rules):
        raise ValueError('Unknown DE policy')
    i=0
    for n,r in enumerate(rules):
        if r.get('outboundTag','').startswith('lastos-limit-') or 'user' in r:
            if i!=n:
                raise ValueError('Unexpected account rule order')
            i+=1
    if any(r.get('outboundTag')==TAG or 'full:lastvn.ru' in r.get('domain',[]) for r in rules) or any(o.get('tag')==TAG for o in outs):
        raise ValueError('Existing portal route')
    rules.insert(i,RULE)
    outs.append(OUT)


def generator(src):
    key=b'("direct", "ru-v4", "block")'
    if src.count(key)!=2 or b'gateway["outbounds"]' not in src or b'gateway["routing"]' not in src:
        raise ValueError('Unknown limits generator, no changes')
    new=src.replace(key,b'("direct", "ru-v4", "block", "lastvn-portal-tls")')
    compile(new,str(GEN),'exec')
    return new


def probe(binary,ca=None,check=None,alternate=False):
    # Local, password-protected test instance. No production inbounds or secrets.
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0))
        port=sock.getsockname()[1]
    pw=secrets.token_hex(16)
    cfg=dict(log={'loglevel':'none'},inbounds=[dict(listen='127.0.0.1',port=port,protocol='socks',
        settings={'auth':'password','accounts':[{'user':'check','pass':pw}]},
        sniffing={'enabled':True,'destOverride':['tls'],'routeOnly':True})],
        outbounds=[dict(tag='block',protocol='blackhole'),OUT],routing={'rules':[RULE]})
    if alternate:
        cfg['routing']['rules']=[ALT_RULE]
        cfg['outbounds'][-1]=ALT_OUT
    https_port=19443 if alternate else 443
    origin='https://lastvn.ru:19443' if alternate else 'https://lastvn.ru'
    with tempfile.NamedTemporaryFile(suffix='.json') as f:
        f.write(json.dumps(cfg).encode())
        f.flush()
        child=sp.Popen([binary,'run','-c',f.name],stdout=sp.DEVNULL)
        try:
            for _ in range(50):
                if child.poll() is not None:
                    raise RuntimeError('Test Xray failed')
                try:
                    with socket.create_connection(('127.0.0.1',port),timeout=.2):
                        break
                except OSError:
                    time.sleep(.05)
            else:
                raise RuntimeError('Test Xray unavailable')
            base=['curl','-q','-fsS','--noproxy','','--max-time','7','--proxy-user','check:'+pw,
                  '-w','%{http_code}']
            if ca:
                base+=['--cacert',ca]
            for mode in ('domain','tls','fake-ip-tls'):
                opt=['--socks5-hostname' if mode=='domain' else '--socks5','127.0.0.1:'+str(port)]
                if mode!='domain':
                    ip='198.19.0.9' if mode=='fake-ip-tls' else '92.243.74.67'
                    opt+=['--resolve',f'lastvn.ru:{https_port}:'+ip]
                if check is not None:
                    check(mode+('-19443' if alternate else ''),base+opt,origin)
                    continue
                if sp.check_output(base+opt+[origin+'/'])!=PAGE.read_bytes()+b'200':
                    raise RuntimeError('Unexpected portal response')
                print(mode,'PORTAL_TLS_OK')
            if check is not None:
                return
            resp=sp.check_output(base+opt+['-H','Origin: '+origin,'-H','Content-Type: application/json',
                                 '-d','{"op":"status"}',origin+'/account/'])
            if not resp.endswith(b'200') or not {'ru','de','mail'}<=json.loads(resp[:-3]).keys():
                raise RuntimeError('Unexpected API response')
            print('PORTAL_API_OK')
        finally:
            child.terminate()
            child.wait(timeout=5)


def write(p,body):
    if p!=GEN:
        return de.atomic(p,body)
    st=p.stat()
    with tempfile.NamedTemporaryFile(dir=p.parent,delete=False) as f:
        f.write(body)
        os.fchown(f.fileno(),st.st_uid,st.st_gid)
        os.fchmod(f.fileno(),st.st_mode&0o755)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name,p)


def audit(*,inspect_only=False):
    installed=[]
    for path,service in de.UNITS.items():
        cfg=json.loads(path.read_bytes())
        rules=cfg['routing']['rules']
        found=[n for n,r in enumerate(rules) if r.get('outboundTag')==TAG]
        targets=[o for o in cfg['outbounds'] if o.get('tag')==TAG]
        has_pair = len(found)==2 and rules[found[0]:found[0]+4]==WEB_RULES+WEB_IP_RULES
        ok=((has_pair or len(found)==1) and rules[found[0]] in (RULE,WEB_RULES[0]) and targets==[OUT]
            and all(r.get('outboundTag','').startswith('lastos-limit-') for r in rules[:found[0]]))
        if (found or targets) and not ok:
            sys.exit(service+' CUSTOM_ROUTE no changes')
        clients=[i for i in cfg['inbounds'] if i.get('protocol') in ('vless','vmess','trojan','shadowsocks')]
        tls=sum(bool(b.get('enabled') and 'tls' in b.get('destOverride',[]) and not b.get('metadataOnly'))
                for b in (i.get('sniffing',{}) for i in clients))
        print(service,'RULE_OK' if ok else 'RULE_MISSING','TLS sniffing',tls,'/',len(clients))
        installed.append(ok)
    if inspect_only:
        return
    if not any(installed):
        install('check')
        print('READY_TO_INSTALL')
        return
    if not all(installed):
        sys.exit('PARTIAL_INSTALL no changes')
    if not all(de.ready(p) for p in de.UNITS):
        sys.exit('SERVICE_NOT_READY')
    probe(de.XRAY)
    print('ROUTE_PRESENT isolated test only; no changes')


def install(mode):
    undo=mode=='rollback'
    old={}
    new={}
    for p in FILES:
        if p.is_symlink() or p.stat().st_uid or p.stat().st_mode&0o022:
            raise ValueError('Unsafe file '+str(p))
        old[p]=p.read_bytes()
        if undo:
            if old[p]!=(BACK/(p.name+'.after')).read_bytes():
                raise ValueError('Refusing stale rollback')
            new[p]=(BACK/p.name).read_bytes()
        elif p==GEN:
            new[p]=generator(old[p])
        else:
            if not de.ready(p):
                raise ValueError('Inactive service '+de.UNITS[p])
            cfg=json.loads(old[p])
            configure(cfg)
            new[p]=json.dumps(cfg,ensure_ascii=False,indent=2).encode()
        if p!=GEN:
            with tempfile.NamedTemporaryFile(suffix='.json') as f:
                f.write(new[p])
                f.flush()
                sp.run([de.XRAY,'run','-test','-c',f.name],check=True,stdout=sp.DEVNULL)
    if not undo:
        active=sp.check_output(['nginx','-T','-q'])
        listeners=re.findall(rb'(?m)^\s*listen\s+[^;]*:29444\b[^;]*;',active)
        if len(listeners)!=1 or listeners[0].strip()!=b'listen 127.0.0.1:29444 ssl proxy_protocol;':
            raise ValueError('No matching portal listener')
        probe(de.XRAY)
        if mode=='check':
            print('CHECK_OK no changes')
            return
        BACK.mkdir(mode=0o700)
        for p in FILES:
            (BACK/p.name).write_bytes(old[p])
            (BACK/(p.name+'.after')).write_bytes(new[p])
        for p in [Path(__file__),Path(de.__file__)]:
            (BACK/p.name).write_bytes(p.read_bytes())
    if any(p.read_bytes()!=old[p] for p in FILES):
        raise RuntimeError('Concurrent update')
    try:
        for p in FILES:
            write(p,new[p])
        de.restart(de.UNITS)
        if any(p.read_bytes()!=new[p] for p in FILES):
            raise RuntimeError('Configuration regenerated')
        if not undo:
            probe(de.XRAY)
    except BaseException:
        for p in FILES:
            write(p,old[p])
        de.restart(de.UNITS)
        if not undo:
            BACK.rename(str(BACK)+'.failed.'+str(time.time_ns()))
        print('PREVIOUS_CONFIG_RESTORED')
        raise
    if undo:
        BACK.rename(str(BACK)+'.restored.'+str(time.time_ns()))
    print('PORTAL_ROUTE_'+mode.upper()+'_OK')


if __name__=='__main__':
    if os.geteuid() or not Path('/etc/lastvn-central-de').exists() or sys.argv[1:] not in (['apply'],['check'],['rollback'],['audit']):
        sys.exit('DE root: audit | check | apply | rollback')
    os.umask(0o077)
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if sys.argv[1]=='audit':
            audit()
        else:
            install(sys.argv[1])
