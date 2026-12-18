"""Read-only Split route audit. No client credentials, log lines or endpoint lists in output."""
import collections
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time

WG = 'lv-ru6'
RU = 'fd42:4c56:72::1'
DE = 'fd42:4c56:72::3'
OUTER = '2a14:a084:20ad::2'
ROOT = Path('/usr/local/etc/xray/config.json')
GW = Path('/etc/lastos-limits-egress.json')


def run(*cmd):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=4,env=dict(os.environ,LC_ALL='C'))
        return p.stdout.strip() if p.returncode==0 else ''
    except (OSError, subprocess.SubprocessError):
        return ''


def device(addr):
    route = run('ip','-6','route','get',addr).split()
    return route[route.index('dev')+1] if 'dev' in route else '?'


def policy(config):
    ru = [o for o in config['outbounds'] if o.get('tag')=='ru-v4']
    if not ru:
        return 'NO_RU_EXIT'
    settings = ru[0].get('settings',{})
    servers = settings.get('servers',[settings])
    if ru[0].get('protocol')!='socks' or len(servers)!=1 or (servers[0].get('address'),servers[0].get('port'))!=(RU,11086):
        return 'OTHER_RU_EXIT'
    order=[]
    for rule in config['routing']['rules']:
        tag=rule.get('outboundTag')
        if tag=='ru-v4' and 'domain' in rule:
            order.append('RU-domains')
        if 'geoip:ru' in rule.get('ip',[]):
            order.append('RU-IP='+str(tag if tag in ('direct','ru-v4','block') else 'other'))
        if tag=='direct' and 'regexp:.+' in rule.get('domain',[]):
            order.append('default-domains=DE')
        if '0.0.0.0/0' in rule.get('ip',[]):
            order.append('IPv4='+str(tag if tag in ('direct','ru-v4','block') else 'other'))
    return 'WG '+','.join(order)


def check_meters(config,limits):
    inbound,=[i for i in config['inbounds'] if str(i.get('port'))=='443' and i.get('protocol')=='vless']
    clients=inbound['settings']['clients']
    rules=config['routing']['rules']
    out={o.get('tag'):o for o in config['outbounds']}
    seen=set()
    bad=0
    for client in clients:
        name=client.get('email')
        if name in limits and limits[name].get('blocked'):
            continue
        tag='lastos-limit-'+str(name)
        port=limits.get(name,{}).get('port')
        applicable=[r for r in rules if inbound.get('tag') in r.get('inboundTag',[inbound.get('tag')]) and name in r.get('user',[name])]
        settings=out.get(tag,{}).get('settings',{})
        peer=settings.get('vnext',[settings])
        if (not port or port in seen or not applicable or applicable[0].get('outboundTag')!=tag
                or applicable[0].get('user')!=[name] or len(peer)!=1
                or peer[0].get('address')!='127.0.0.1' or peer[0].get('port')!=port):
            bad+=1
        seen.add(port)
    return len(seen),bad


def counters():
    result={}
    for file in ('snmp','netstat'):
        lines=Path('/proc/net',file).read_text().splitlines()
        for header,row in zip(lines[::2],lines[1::2]):
            if header.split()[0] in ('Tcp:','TcpExt:','Udp:'):
                for name,val in zip(header.split()[1:],row.split()[1:]):
                    if name in ('RetransSegs','ListenDrops','TCPTimeouts','RcvbufErrors','SndbufErrors'):
                        result[name]=int(val)
    for key in ('rx_bytes','tx_bytes','rx_dropped','tx_dropped'):
        f=Path('/sys/class/net',WG,'statistics',key)
        if f.exists():
            result[key]=int(f.read_text())
    return result


def service(unit):
    values=run('systemctl','show',unit,'-p','ActiveState,NRestarts,MainPID').splitlines()
    v=dict(line.split('=',1) for line in values if '=' in line)
    return (v.get('ActiveState','?'),v.get('NRestarts','?'),v.get('MainPID','?'))


def connections(de):
    # Only counts; discard socket addresses locally.
    s=run('ss','-Hnt','state','established')
    counts=collections.Counter()
    for row in s.splitlines():
        cols=row.split()
        if len(cols)<4:
            continue
        local,peer=cols[-2:]
        if de:
            if local.endswith(':443'):
                counts['viaRU' if RU in peer else 'other443']+=1
            if peer.endswith(':11086') and RU in peer:
                counts['RUexit']+=1
            if peer.endswith(':19450') and OUTER in peer:
                counts['WSS']+=1
        else:
            if local.endswith(':19444'):
                counts['relayIn']+=1
            if peer.endswith(':443') and DE in peer:
                counts['relayOut']+=1
    return counts


def main():
    addrs=run('ip','-6','-o','addr','show','dev',WG)
    own={str(ipaddress.ip_interface(line.split()[3]).ip) for line in addrs.splitlines()}
    if len(own & {RU,DE})!=1:
        raise SystemExit('NO_EXPECTED_WG_ADDRESS')
    de=DE in own
    peer=RU if de else DE
    units=['lastvn-ru6-ws','nginx']+(['xray','lastvn-front','lastos-limits','lastvn-hq'] if de else
            ['lastvn-sub-upload.socket','lastvn-sub-upload.service','lastvn-ru6-egress'])
    print('DE' if de else 'RU','UTC',time.strftime('%H:%M:%S',time.gmtime()),'inner='+device(peer),
          'outer='+device(OUTER if de else '2a0b:4140:4009::2'))
    if de:
        try:
            config=json.loads(ROOT.read_bytes())
            print('DE policy',policy(config))
            print('Meter policy',policy(json.loads(GW.read_bytes())))
            print('Split meters=%d review=%d'%check_meters(config,json.loads(Path('/etc/lastos-limits.json').read_bytes())))
        except (OSError,KeyError,ValueError,TypeError):
            print('CHECK_POLICY_LAYOUT')
    start={u:service(u) for u in units}
    print('Units (state/restarts)',*(u+'='+s[0]+'/'+s[1] for u,s in start.items()))
    print('60s: reproduce Split now',flush=True)
    before=counters()
    probes=[]
    if shutil.which('ping') and device(peer)==WG:
        for size in (32,1232):
            probes.append((size,subprocess.Popen(['ping','-6','-I',WG,'-q','-n','-s',str(size),'-i','1','-c','55','-w','59',peer],
                       stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,env=dict(os.environ,LC_ALL='C'))))
    samples=[]
    started=time.monotonic()
    for i in range(30):
        samples.append(connections(de))
        time.sleep(max(0,started+2*(i+1)-time.monotonic()))
    after=counters()
    print('Deltas',*(k+'='+str(after[k]-v) for k,v in before.items() if k in after))
    for size,p in probes:
        output=p.communicate()[0]
        loss=re.search(r'[0-9.]+% packet loss',output)
        print('WG',size,loss[0] if loss else 'NO_RESULT',*(s for s in output.splitlines() if s.startswith('rtt')))
    if not probes:
        print('PING_SKIPPED')
    keys=['viaRU','other443','RUexit','WSS'] if de else ['relayIn','relayOut']
    for key in keys:
        values=[r[key] for r in samples]
        print(key,'min/max',min(values),max(values),'zero samples',values.count(0))
    print('Changed units',*(u for u in units if start[u]!=service(u)))
    print('END_PATHCHECK')


if __name__=='__main__':
    main()
