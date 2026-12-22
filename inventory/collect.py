"""LastVN 1.2 A. Read local state, print JSON to stdout. No active probes."""
import argparse
import collections
import datetime
import hashlib
import ipaddress
import json
import sys
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import time

PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
UNITS = ('lastvn-front','nginx','xray','lastos-limits','lastvn-hq','lastvn-data',
         'lastvn-portal','lastvn-manager','lastvn-subscription','lastvn-ru-relay',
         'lastvn-ru6-ws','irqbalance')
CONFIG = ('/usr/local/etc/xray/config.json','/etc/lastos-limits-egress.json',
          '/etc/lastos-limits.json','/etc/lastvn-hq.json','/etc/lastvn-front/front.cfg',
          '/etc/nginx/conf.d/lastvn-domain.conf','/etc/nginx/conf.d/lastvn-domain-direct.conf',
          '/etc/nginx/conf.d/lastvn-ws.conf','/opt/lastvn-portal/index.html',
          '/opt/lastvn-portal/portal.py','/usr/local/sbin/lastos-limits')
TABLES = set('users user_identities sessions subscriptions devices device_credentials enrollment_tokens invitations security_events admin_audit node_state telegram portal_signed usage usage_upload challenges'.split())
SYSCTL = ('net.ipv4.tcp_congestion_control net.ipv4.tcp_available_congestion_control '
          'net.ipv4.tcp_window_scaling net.ipv4.tcp_moderate_rcvbuf net.ipv4.tcp_rmem '
          'net.ipv4.tcp_wmem net.ipv4.tcp_mtu_probing net.ipv4.tcp_fastopen '
          'net.core.default_qdisc net.core.rmem_max net.core.wmem_max net.core.somaxconn '
          'net.core.netdev_max_backlog net.ipv4.tcp_max_syn_backlog '
          'net.netfilter.nf_conntrack_count net.netfilter.nf_conntrack_max '
          'net.ipv6.conf.all.disable_ipv6 net.ipv4.ip_forward net.ipv6.conf.all.forwarding').split()


def read(path):
    try:
        return Path(path).read_text().strip()
    except (OSError,UnicodeError):
        return None


def command(*args):
    exe=shutil.which(args[0],path=PATH)
    if not exe:
        return None
    try:
        p=subprocess.run([exe,*args[1:]],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,timeout=4,env={'PATH':PATH,'LC_ALL':'C'},
            text=True,errors='replace')
        return p.stdout.strip() if p.returncode==0 else None
    except (OSError,subprocess.TimeoutExpired):
        return None


def version(program,flag):
    line=(command(program,flag) or '').splitlines()
    m=re.search(r'\b\d+(?:\.\d+){1,4}\b',line[0]) if line else None
    return m.group() if m else None


def db_info(path):
    # Never create WAL/SHM or acquire locks. Skip live journals.
    if not path.is_file() or path.is_symlink():
        return None
    with path.open('rb') as f:
        header=f.read(100)
    if len(header)!=100 or not header.startswith(b'SQLite format 3\0'):
        return {'format':'unknown'}
    data={'format':'sqlite','bytes':path.stat().st_size,
          'writer_version':int.from_bytes(header[96:100],'big'),
          'user_version':int.from_bytes(header[60:64],'big'),
          'wal':Path(str(path)+'-wal').exists()}
    if data['wal'] or Path(str(path)+'-journal').exists():
        data['schema']='deferred'
        return data
    # SQLite immutable prevents any side effects. Report metadata only.
    db=sqlite3.connect(path.as_uri()+'?mode=ro&immutable=1',uri=True)
    try:
        db.execute('PRAGMA trusted_schema=OFF')
        data['schema']=sorted(TABLES.intersection(r[0] for r in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")))
    finally:
        db.close()
    return data


def allowed(value,options):
    return value if value in options else 'other'


def xray(data):
    transports=[]
    ids=set()
    for item in data.get('inbounds',[]):
        stream=item.get('streamSettings',{})
        for user in item.get('settings',{}).get('clients',[]):
            if user.get('id'):
                ids.add(user['id'])
        transports.append(dict(port=item.get('port') if type(item.get('port')) is int else None,
            protocol=allowed(item.get('protocol'),('vless','socks','dokodemo-door','tun')),
            network=allowed(stream.get('network','tcp'),('tcp','raw','ws','grpc','xhttp','httpupgrade')),
            security=allowed(stream.get('security','none'),('tls','reality','none'))))
    rules=[]
    meters=0
    for r in data.get('routing',{}).get('rules',[]):
        tag=r.get('outboundTag','')
        if tag.startswith('lastos-limit-'):
            meters+=1
            continue
        domains=r.get('domain',[])
        rules.append(dict(exit=allowed(tag,('direct','block','ru-v4','ru-v6','nl-v6','lastvn-portal-tls')),
            domains=len(domains),ips=len(r.get('ip',[])),
            ru='domain:ru' in domains,rf=bool({'domain:рф','domain:xn--p1ai'}.intersection(domains)),
            portal='full:lastvn.ru' in domains,ru_ip='geoip:ru' in r.get('ip',[])))
    exits=[]
    for o in data.get("outbounds",[]):
        if o.get("tag") not in ("direct","ru-v4","ru-v6","lastvn-portal-tls"):
            continue
        sock=o.get("streamSettings",{}).get("sockopt",{})
        he=sock.get("happyEyeballs",{})
        exits.append(dict(tag=o["tag"],strategy=allowed(sock.get("domainStrategy"),
            ("ForceIP","UseIP","UseIPv6v4","UseIPv4","AsIs","ForceIPv4")),
            ipv6_first=he.get("prioritizeIPv6") is True,
            race_ms=he.get("tryDelayMs") if type(he.get("tryDelayMs")) is int else None))
    return dict(exits=exits,inbounds=transports,distinct_ids=len(ids),meter_rules=meters,rules=rules,
                stats='stats' in data,stats_service='StatsService' in data.get('api',{}).get('services',[]))


def config(path):
    if not path.is_file() or path.is_symlink():
        return None
    if path.stat().st_size>16*1024*1024:
        return {'error':'oversize'}
    raw=path.read_bytes()
    out={'sha256':hashlib.sha256(raw).hexdigest(),'mode':oct(path.stat().st_mode & 0o777)}
    if path.suffix=='.json':
        data=json.loads(raw)
        if path.name=='lastvn-hq.json':
            out['limits']={k:data[k] for k in ('link','pool','cir','pir','reserve','shared','interval')
                           if type(data.get(k)) in (int,float,bool)}
        elif path.name=='lastos-limits.json':
            out['meters']=len(data)
            out['rates']=dict(collections.Counter(v['mbps'] for v in data.values() if type(v.get('mbps')) is int))
        else:
            out.update(xray(data))
    elif path.name=='front.cfg':
        out['sni']={host:bool(re.search(rb'req\.ssl_sni\s+-i\s+'+re.escape(host.encode())+rb'\s',raw))
                    for host in ('lastvn.ru','www.lastvn.ru','92-243-74-67.sslip.io')}
    elif path.name=='lastos-limits':
        out['flow_ranges']=b'# LastVN flow networks v1' in raw
    return out


def safe(fn,arg):
    try:
        return fn(arg)
    except (OSError,sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,OverflowError):
        return {'error':'unreadable'}


def cpu():
    return {r[0]:list(map(int,r[1:9])) for r in (s.split() for s in read('/proc/stat').splitlines())
            if r and r[0].startswith('cpu')}


def sample(seconds):
    a=cpu()
    time.sleep(seconds)
    b=cpu()
    out={}
    for key in a.keys() & b.keys():
        delta=[y-x for x,y in zip(a[key],b[key])]
        total=sum(delta)
        if total>0:
            out[key]=[round(100*n/total,2) for n in (total-sum(delta[3:5]),delta[6],delta[7])]
    return out


def listeners():
    ports=collections.Counter()
    for proto in ('tcp','udp','tcp6','udp6'):
        for line in (read('/proc/net/'+proto) or '').splitlines()[1:]:
            row=line.split()
            if row[3]!=('0A' if proto.startswith('tcp') else '07'):
                continue
            addr,p=row[1].split(':')
            raw=bytes.fromhex(addr)
            if sys.byteorder=='little':
                raw=b''.join(raw[i:i+4][::-1] for i in range(0,len(raw),4))
            ip=ipaddress.ip_address(raw)
            scope='local' if ip.is_loopback else 'any' if ip.is_unspecified else 'bound'
            port=int(p,16)
            label='meters' if scope=='local' and 16100<=port<17100 else str(port)
            ports[f'{proto}/{scope}/{label}']+=1
    return dict(ports)


def nic(dev,detail):
    base=Path('/sys/class/net')/dev
    out={k:read(base/k) for k in ('mtu','speed','operstate','device/numa_node')}
    out['queues']={k:len(list((base/'queues').glob(k+'-*'))) for k in ('rx','tx')}
    out['stats']={k:read(base/'statistics'/k) for k in
        ('rx_bytes','tx_bytes','rx_dropped','tx_dropped','rx_errors','tx_errors')}
    if (base/'device').exists():
        for flag in ('-i','-l','-k','-S'):
            text=command('ethtool',flag,dev)
            if text and not detail:
                text='\n'.join(l for l in text.splitlines() if re.match(
                    r'^(driver:|version:|Combined:|RX:|TX:|Pre-set|Current hardware|[a-z-]+: (on|off)|\s*\w*(drop|error|miss)\w*:)',l))
            out[flag]=text
        out['irq_affinity']={i.name:read('/proc/irq/'+i.name+'/smp_affinity_list')
            for i in (base/'device/msi_irqs').glob('*') if i.name.isdigit()}
    return out


def tcp_counters():
    result={}
    for filename in ('/proc/net/snmp','/proc/net/netstat'):
        lines=(read(filename) or '').splitlines()
        for header,row in zip(lines[::2],lines[1::2]):
            if header.startswith(('Tcp:', 'TcpExt:')):
                for name,val in zip(header.split(),row.split()):
                    if name in ('RetransSegs','TCPTimeouts','ListenDrops','ListenOverflows','OutSegs','InErrs','TCPSynRetrans'):
                        result[name]=int(val)
    return result


def collect(role,detail=False):
    data=dict(format=1,role=role,utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        kernel=command('uname','-r'),virt=command('systemd-detect-virt'),cpu=command('lscpu'),
        nproc=command('nproc'),memory=command('free','-h'),disk=command('lsblk','-o','TYPE,SIZE,ROTA'),
        xray=version('xray','version'),sqlite_reader=sqlite3.sqlite_version,
        cgroup={k:read('/sys/fs/cgroup/'+k) for k in ('cgroup.controllers','cpu.max','memory.max')},
        pressure={k:read('/proc/pressure/'+k) for k in ('cpu','memory','io')},
        knobs={k:read('/proc/sys/'+k.replace('.','/')) for k in SYSCTL},listeners=listeners(),
        cpu_busy_softirq_steal_pct=sample(1),network={},services={},routes={})
    data['configs']={f:safe(config,Path(f)) for f in CONFIG}
    data['db']={f:safe(db_info,Path(f)) for f in
        ('/var/lib/lastvn-portal/accounts.db','/var/lib/lastos-limits/usage.db')}
    for unit in UNITS:
        data['services'][unit]=command('systemctl','show',unit+'.service',
            '-p','LoadState,ActiveState,NRestarts,MemoryHigh,MemoryMax,CPUWeight,IOWeight,TasksMax')
    for dev in sorted(Path('/sys/class/net').iterdir()):
        data['network'][dev.name]=nic(dev.name,detail)
    for family in ('-4','-6'):
        routes=command('ip',family,'route','show','table','all')
        if routes is not None and not detail:
            routes=dict(collections.Counter('default' if line.startswith('default ') else
                line.split()[0] if line.split()[0] in ('blackhole','unreachable','local','broadcast') else 'other'
                for line in routes.splitlines() if line.strip()))
        data['routes'][family]=routes
    data['qdisc']=command('tc','-s','qdisc','show')
    data['irq_count']=len((read('/proc/interrupts') or '').splitlines())
    data['softirqs']=read('/proc/softirqs')
    data['tcp_counters']=tcp_counters()
    data['backlog']=read('/proc/net/softnet_stat') if detail else None
    data['tc_classes']=command('tc','-s','class','show','dev','lo') if detail else None
    data['tc_filters']=command('tc','filter','show','dev','lo') if detail else None
    if detail:
        data['interrupts']=read('/proc/interrupts')
    data['default_smp_affinity']=read('/proc/irq/default_smp_affinity')
    data['controller_scope'] = read('/proc/self/cgroup') if detail else None
    return data


def summary(d):
    print("LastVN 1.2 A",d['role'],d['utc'][:19],"UTC")
    print("kernel",d['kernel'],"virt",d['virt'],"nproc",d['nproc'],"Xray",d['xray'])
    print("cpu.max",d['cgroup']['cpu.max'],"memory.max",d['cgroup']['memory.max'])
    print(next((r for r in (d['memory'] or '').splitlines() if r.startswith('Mem:')), 'RAM unknown'))
    sample=d['cpu_busy_softirq_steal_pct']
    print("peak core busy/softirq/steal %",*[max((v[i] for k,v in sample.items() if k!='cpu'),default=None) for i in range(3)])
    for name,obj in d['network'].items():
        if name!='lo':
            print(name,"MTU",obj['mtu'],"RX/TX queues",obj['queues']['rx'],obj['queues']['tx'],"reported Mbps",obj['speed'])
    for family,routes in d['routes'].items():
        print(family,"default routes",routes.get("default",0) if isinstance(routes,dict) else sum(r.startswith("default ") for r in routes.splitlines()) if routes is not None else "?")
    print('TCP cumulative',d['tcp_counters'])
    print("TCP",d['knobs']['net.ipv4.tcp_congestion_control'],"qdisc",d['knobs']['net.core.default_qdisc'])
    print("active",*[k for k,v in d['services'].items() if v and 'ActiveState=active' in v.splitlines()])
    print('listeners',*sorted(d['listeners']))
    for dev,obj in d['network'].items():
        if obj.get('-i'):
            print(dev,next((line for line in obj['-i'].splitlines() if line.startswith('driver:')), 'unknown driver'))
    print('qdisc types',*sorted(set(re.findall(r'^qdisc ([a-z0-9_]+)',d['qdisc'] or '',re.M))))
    for f,obj in d['db'].items():
        print(Path(f).name,"SQLite writer", (obj or {}).get('writer_version'),"schema",(obj or {}).get('schema'))
    for f,obj in d['configs'].items():
        if not obj:
            continue
        name=Path(f).name
        print(name,obj.get('mode','?'),obj.get('sha256','unknown')[:12],obj.get('error',''))
        for k in ('limits','sni','rates','flow_ranges'):
            if k in obj: print(k,obj[k])
        if 'inbounds' in obj:
            print("ports",*[v['port'] for v in obj['inbounds']],"IDs",obj['distinct_ids'],"meters",obj['meter_rules'],"StatsService",obj['stats_service'])
            print("rules",*[r['exit']+':'+','.join(k for k in ('ru','rf','portal','ru_ip') if r[k]) for r in obj['rules'] if any(r[k] for k in ('ru','rf','portal','ru_ip'))])
            for o in obj['exits']:
                if o['tag']=='direct': print('direct',o['strategy'],'IPv6 first',o['ipv6_first'],'race ms',o['race_ms'])
    print("END_LASTVN_A")


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('role',choices=['DE','RU','LAB'])
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument('--summary',action='store_true')
    mode.add_argument('--snapshot',action='store_true',help='Full JSON to stdout, brief report to stderr')
    mode.add_argument('--local-detail',action='store_true',help='Private routes and IRQ details. Keep on the node.')
    args=parser.parse_args()
    report=collect(args.role,args.local_detail or args.snapshot)
    if args.snapshot:
        from contextlib import redirect_stdout
        with redirect_stdout(sys.stderr):
            summary(report)
    if args.summary:
        summary(report)
    else:
        print(json.dumps(report,sort_keys=True,ensure_ascii=False))
