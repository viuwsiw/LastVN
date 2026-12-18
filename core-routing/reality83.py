"""DE only. Publish the managed raw REALITY transport on the second IPv4."""
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile
import time

IP = '83.141.87.71'
MAIN = '92.243.74.67'
HA = Path('/etc/lastvn-front/front.cfg')
NG = Path('/etc/nginx/conf.d/lastvn-domain-direct.conf')
SUB = Path('/usr/local/sbin/lastos-subscriptions')
XR = Path('/usr/local/etc/xray/config.json')
BACK = Path('/root/lastvn-reality83-v1')
FILES = (HA, NG, SUB, XR)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def raw(config):
    nodes = config['inbounds']
    main, = [i for i in nodes if str(i['port']) == '443']
    stream = main['streamSettings']
    require(main['protocol']=='vless' and stream['network'] in ('xhttp','splithttp')
            and stream['security']=='reality', 'Unexpected main transport')
    reality = stream['realitySettings']
    names = reality['serverNames']
    require(names and all(re.fullmatch('[a-zA-Z0-9.-]+', n) and n.lower() != 'lastvn.ru'
                          for n in names), 'Unsupported server names')
    found = [i for i in nodes if i.get('tag') == 'lastvn-tcp' or str(i['port'])=='2443']
    require(main['settings'].get('decryption')=='none' and
            not any(c.get('flow') for c in main['settings']['clients']), 'Custom VLESS settings')
    if not found:
        for rule in config.get('routing',{}).get('rules',[]):
            tags = rule.get('inboundTag', [])
            if main['tag'] in tags and 'lastvn-tcp' not in tags:
                tags.append('lastvn-tcp')
        node = {k:main[k] for k in ('protocol','settings','sniffing') if k in main}
        node.update(tag='lastvn-tcp', port=2443, listen='127.0.0.1',
                    streamSettings=dict(network='raw',security='reality'))
        nodes.append(node)
    else:
        node, = found
        require(node.get('tag')=='lastvn-tcp' and str(node['port'])=='2443'
                and node['protocol']=='vless' and node['streamSettings']['network'] in ('raw','tcp')
                and node['streamSettings']['security']=='reality', 'Custom TCP listener')
        require(node['settings']==main['settings'], 'Separate TCP access policy')
    require(not node['streamSettings'].get('sockopt',{}).get('acceptProxyProtocol'),
            'Custom proxy protocol')
    node['streamSettings']['realitySettings'] = reality
    address = {'::':'[::1]', '::1':'[::1]', '0.0.0.0':'127.0.0.1',
               '127.0.0.1':'127.0.0.1'}[node.get('listen','0.0.0.0')]
    return address, names


def front(text, nginx, address, names):
    require('backend lastvn_ru\n' in text and 'server web 127.0.0.1:29444 send-proxy-v2' in text
            and 'lv_tcp83' not in text, 'Unknown HAProxy configuration')
    backend = f'\nbackend lv_tcp83\n    server raw {address}:2443\n'
    acl = '{ req.ssl_sni -i ' + ' '.join(names) + ' }'
    if 'bind [::]:443 v4v6' in text:
        anchor = '    use_backend portal if'
        require(text.count(anchor)==1 and text.count('frontend ')==1, 'Unknown shared frontend')
        text = text.replace(f'    tcp-request content accept if {{ dst {IP} }}\n','')
        anchor = next(line for line in text.splitlines() if line.startswith('    use_backend '))
        rule = f'    use_backend lv_tcp83 if {{ dst {IP} }} ' + acl
        text = text.replace(anchor, rule+'\n'+anchor, 1)
    else:
        require(f'bind {MAIN}:443' in text and IP not in text, 'Unknown DE binding')
        text += f'\nfrontend lv_de83\n    bind {IP}:443\n'
        if nginx is not None:
            pattern = rf'(?m)^ +listen {re.escape(IP)}:443 ssl(?: http2)?;\n'
            nginx, count = re.subn(pattern, '', nginx)
            require(count==1 and '19443 ssl' in nginx and 'server_name lastvn.ru;' in nginx,
                    'Unexpected nginx owner')
            text += ('    tcp-request inspect-delay 5s\n'
                     '    tcp-request content accept if { req.ssl_hello_type 1 }\n'
                     f'    use_backend lv_tcp83 if {acl}\n    default_backend lastvn_ru\n')
        else:
            text += '    default_backend lv_tcp83\n'
    return text+backend, nginx


def subscription(text):
    old = '(user.hostname, settings["raw_port"], {"security": "reality", "type": "tcp", **reality}'
    require(text.count(old)==1, 'Unknown subscription generator')
    new = text.replace(old, f'("{IP}", 443, '+old.split(', ',2)[2])
    compile(new, str(SUB), 'exec')
    return new


def put(path, data, mode):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(data)
        if path.exists():
            st = path.stat()
            os.fchown(f.fileno(),st.st_uid,st.st_gid)
        os.fchmod(f.fileno(),mode)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name,path)


def system(action, service):
    sp.run(['systemctl',action,service],check=True,timeout=45)
    time.sleep(1)
    sp.run(['systemctl','is-active','--quiet',service],check=True,timeout=10)


def switch(data, forward):
    failures = []
    for p in ([XR,NG,HA,SUB] if forward else [SUB,HA,NG,XR]):
        if p not in data:
            continue
        try:
            put(p,data[p],p.stat().st_mode & 0o777)
            if p == NG:
                system('reload','nginx')
                time.sleep(1)
            else:
                system('restart',{HA:'lastvn-front',SUB:'lastvn-subscription',XR:'xray'}[p])
        except Exception as exc:
            if forward:
                raise
            failures.append((p.name, str(exc)))
    require(not failures, 'Rollback incomplete: '+str(failures))


WS_HOST = '92-243-74-67.sslip.io'
WS_SITE = Path('/etc/nginx/conf.d/lastvn-ws.conf')


def repair_front(text):
    require('server nginx 127.0.0.1:19443' in text and
            'use_backend portal if { req.ssl_sni -i '+WS_HOST+' }' in text and
            text.count('backend lv_tcp83\n    server raw ')==1, 'Unknown DE frontend')
    shared = 'bind [::]:443 v4v6' in text
    if not shared and '    default_backend lv_tcp83\n' in text:
        require('frontend lv_de83\n    bind '+IP+':443\n' in text, 'Unknown binding')
        return text
    dst = f'{{ dst {IP} }} ' if shared else ''
    pattern = r'(?m)^    use_backend lv_tcp83 if '+re.escape(dst)+r'\{ req.ssl_sni -i [a-zA-Z0-9. -]+ \}$'
    # Keep explicit site and WS routes. A missing SNI must not send REALITY to the portal.
    rules = [f'    use_backend lastvn_ru if {dst}{{ req.ssl_sni -i lastvn.ru }}']
    if shared:
        rules.append(f'    use_backend portal if {dst}{{ req.ssl_sni -i {WS_HOST} }}')
        if 'lua.lastvn_sni' in text:
            rules += [f'    use_backend {backend} if {dst}{{ var(txn.lastvn_sni) -m str {name} }}'
                      for backend,name in [('lastvn_ru','lastvn.ru'),('portal',WS_HOST)]]
        rules.append('    use_backend lv_tcp83 if '+dst.strip())
        text = text.replace(f'    use_backend lastvn_ru if {dst.strip()}\n','')
    else:
        require('frontend lv_de83\n    bind '+IP+':443\n' in text, 'Missing dedicated DE bind')
        pattern += r'\n    default_backend lastvn_ru'
        rules.append('    default_backend lv_tcp83')
    result,count = re.subn(pattern,'\n'.join(rules),text)
    require(count==1,'Unknown REALITY routing')
    return result


def repair_subscription(source):
    old = '(settings["hostname"], settings["tls_port"], {**tls, "type": "ws",'
    require(source.count(old)==1 and '("83.141.87.71", 443,' in source, 'Expected v1 subscription')
    result = source.replace(old,'("92.243.74.67", 443, {**tls, "type": "ws", "alpn": "http/1.1",')
    grpc = '(settings["hostname"], settings["tls_port"], {**tls, "type": "grpc",'
    require(result.count(grpc)==1,'Unknown gRPC link')
    result = result.replace(grpc,'("92.243.74.67", 443, {**tls, "type": "grpc", "authority": settings["hostname"],')
    compile(result,str(SUB),'exec')
    return result


def ensure_backends(cfg):
    """Reconstruct only managed loopback listeners, keeping account rules."""
    main, = [n for n in cfg['inbounds'] if str(n.get('port')) == '443']
    for net,port in (('ws',16201),('grpc',16202)):
        tag = 'lastvn-tls-'+net
        found = [n for n in cfg['inbounds'] if n.get('tag') == tag or
                 str(n.get('port')) == str(port)]
        require(len(found)<=1, f'Ambiguous {net} backend on {port}')
        if found:
            node = found[0]
            stream = node.get('streamSettings',{})
            require(node.get('listen')=='127.0.0.1' and str(node.get('port'))==str(port)
                    and node.get('protocol')=='vless' and stream.get('network')==net
                    and stream.get('security','none')=='none', f'Conflicting backend on {port}')
            if node.get('tag') != tag:
                require(node.get('settings')==main['settings'],f'Custom {net} access policy')
            if not node.get('tag'):
                node['tag'] = tag
        else:
            node = {k:main[k] for k in ('protocol','settings','sniffing') if k in main}
            node.update(tag=tag,listen='127.0.0.1',port=port,streamSettings={'network':net})
            cfg['inbounds'].append(node)
            for rule in cfg.get('routing',{}).get('rules',[]):
                tags = rule.get('inboundTag',[])
                if main['tag'] in tags and tag not in tags:
                    tags.append(tag)
        node['streamSettings'].setdefault(net+'Settings',{})


def add_location(site, port, path, body):
    require(site.count('server_name '+WS_HOST+';')==1 and
            len(re.findall(r'(?m)^\s*server\s*\{',site))==1 and
            str(port) not in site and path not in site, f'Custom nginx route on {port}')
    anchor = '    server_name '+WS_HOST+';'
    require(site.count(anchor)==1,'Unknown TLS host layout')
    return site.replace(anchor,anchor+'\n'+body,1)


def repair_ws(cfg, settings, site):
    path = settings['path']
    require(settings['hostname']==WS_HOST and settings['tls_port']==19443 and
            re.fullmatch('/[a-zA-Z0-9_/-]+',path), 'Unexpected WS settings')
    require(WS_HOST in site and '19443 ssl' in site, 'Unknown TLS virtual host')
    ws, = [i for i in cfg['inbounds'] if str(i.get('port'))=='16201']
    require(ws['protocol']=='vless' and ws['listen']=='127.0.0.1' and str(ws['port'])=='16201'
            and ws['streamSettings']['network']=='ws', 'Unexpected WS backend')
    ws['streamSettings']['wsSettings']['path'] = path
    pattern = r'(?m)^( +location = )(/[a-zA-Z0-9_/-]+)( \{\n[^{}]*proxy_pass http://127\.0\.0\.1:16201;[^{}]*\})'
    if '16201' not in site:
        return add_location(site,16201,path,f"""    location = {path} {{
        proxy_pass http://127.0.0.1:16201;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_buffering off;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }}""")
    matches = list(re.finditer(pattern,site))
    require(len(matches)==1,'Unknown nginx WS location on 16201')
    location = matches[0]
    require('proxy_set_header Upgrade $http_upgrade;' in location[3], 'Custom upgrade headers')
    require(location[2]==path or 'location = '+path+' ' not in site, 'Duplicate path')
    return site[:location.start(2)]+path+site[location.end(2):]


def repair_grpc(cfg, settings, site):
    name = settings['grpc']
    require(re.fullmatch('[a-zA-Z0-9._-]+',name), 'Unknown gRPC service')
    grpc, = [i for i in cfg['inbounds'] if str(i.get('port'))=='16202']
    require(grpc['protocol']=='vless' and grpc['listen']=='127.0.0.1' and str(grpc['port'])=='16202'
            and grpc['streamSettings']['network']=='grpc', 'Unexpected gRPC backend')
    grpc['streamSettings']['grpcSettings']['serviceName'] = name
    pattern = r'(?m)^( +location \^~ /)([a-zA-Z0-9._-]+)(/ \{\n[^{}]*grpc_pass grpc://127\.0\.0\.1:16202;[^{}]*\})'
    if '16202' not in site:
        require('http2 on;' in site or 'ssl http2;' in site,'HTTP/2 not configured')
        return add_location(site,16202,'/'+name+'/',f"""    location ^~ /{name}/ {{
        grpc_pass grpc://127.0.0.1:16202;
        client_max_body_size 0;
        grpc_read_timeout 300s;
        grpc_send_timeout 300s;
    }}""")
    matches = list(re.finditer(pattern,site))
    require(len(matches)==1,'Unknown nginx gRPC location on 16202')
    loc = matches[0]
    require(loc[2]==name or 'location ^~ /'+name+'/' not in site, 'Duplicate service')
    body = loc[3]
    if 'client_max_body_size' not in body:
        body = body.replace('grpc_pass ', 'client_max_body_size 0;\n        grpc_pass ',1)
    return site[:loc.start(2)]+name+body+site[loc.end():]


def repair(before, settings):
    cfg = json.loads(before[XR])
    address,_ = raw(cfg)
    ensure_backends(cfg)
    site = repair_ws(cfg,settings,before[WS_SITE].decode())
    site = repair_grpc(cfg,settings,site)
    ha = repair_front(before[HA].decode())
    require('server raw '+address+':2443' in ha, 'TCP backend mismatch')
    after = {HA:ha.encode(),SUB:repair_subscription(before[SUB].decode()).encode()}
    if site.encode()!=before[WS_SITE]:
        after[WS_SITE] = site.encode()
    if cfg!=json.loads(before[XR]):
        after[XR] = json.dumps(cfg,indent=2).encode()
    return after


def main(action):
    global BACK, NG, FILES
    v2 = action in ('repair','undo')
    if v2:
        BACK = Path('/root/lastvn-reality83-v2')
        NG = WS_SITE
        FILES = (HA, NG, SUB, XR)
        action = 'apply' if action=='repair' else 'rollback'
    if action=='rollback':
        before = {p:(BACK/p.name).read_bytes() for p in FILES if (BACK/p.name).exists()}
        require(HA in before and SUB in before, 'No backup')
        for p in before:
            require(p.read_bytes() in (before[p], (BACK/(p.name+'.new')).read_bytes()),'File changed: '+p.name)
        switch(before,False)
        BACK.rename(BACK.with_name(BACK.name+'.restored.'+str(time.time_ns())))
        print('ROLLBACK_OK')
        return
    require(action=='apply' and not BACK.exists(),'Check action or existing backup')
    addresses = {a['local'] for d in json.loads(sp.check_output(['ip','-j','-4','addr']))
                 for a in d['addr_info']}
    require({IP,MAIN} <= addresses and Path('/etc/lastvn-central-de').is_file(),
            'Requires both IPv4 addresses on central DE')
    require(json.loads(Path('/etc/lastos-transports.json').read_bytes())['raw_port']==2443,
            'Custom port')
    for p in FILES:
        require(not p.is_symlink() and (not p.exists() or
                (p.is_file() and p.stat().st_uid==0 and not p.stat().st_mode & 0o022)), 'Unsafe file')
    before = {p:p.read_bytes() for p in FILES if p.exists()}
    if v2:
        after = repair(before,json.loads(Path('/etc/lastos-transports.json').read_bytes()))
    else:
        cfg = json.loads(before[XR])
        address,names = raw(cfg)
        ha = before[HA].decode()
        native = NG in before and (IP+':443').encode() in before[NG]
        require(not (native and 'bind [::]:443 v4v6' in ha),'Conflicting listeners')
        ha,ng = front(ha,before[NG].decode() if native else None,address,names)
        after = {HA:ha.encode(),SUB:subscription(before[SUB].decode()).encode()}
        if native:
            after[NG] = ng.encode()
        if cfg != json.loads(before[XR]):
            after[XR] = json.dumps(cfg,indent=2).encode()
    with tempfile.NamedTemporaryFile() as f:
        f.write(after[HA])
        f.flush()
        sp.run(['/usr/sbin/haproxy','-c','-f',f.name],check=True)
    if XR not in after and sp.run(['systemctl','is-active','--quiet','xray']).returncode:
        system('start','xray')
    before = {p:before[p] for p in after}
    require(all(p.read_bytes()==before[p] for p in before),'Concurrent update')
    BACK.mkdir(mode=0o700)
    for p in after:
        put(BACK/p.name,before[p],0o600)
        put(BACK/(p.name+'.new'),after[p],0o600)
    put(BACK/'rollback.py',Path(__file__).read_bytes(),0o700)
    try:
        switch(after,True)
    except BaseException:
        switch({p:v for p,v in before.items() if p.read_bytes()!=v},False)
        BACK.rename(BACK.with_name(BACK.name+'.failed.'+str(time.time_ns())))
        raise
    print('DE_TRANSPORTS_V2_APPLIED' if v2 else 'DE_REALITY_83_APPLIED')


if __name__=='__main__':
    require(os.geteuid()==0 and len(sys.argv)==2,'root: apply|rollback|repair|undo')
    os.umask(0o077)
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        main(sys.argv[1])
