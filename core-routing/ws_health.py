"""Passive Linux WS path counters. No payloads, endpoints or remote traffic."""
from collections import Counter
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import time

PORTS=(19450,19449,443,16201)
SYS=Path('/proc/sys/net')


def command(*args):
    try:
        return subprocess.check_output(args,stderr=subprocess.DEVNULL,text=True,timeout=5)
    except (OSError,subprocess.SubprocessError):
        return ''


def read(path):
    try:
        return ' '.join(Path(path).read_text().split())
    except OSError:
        return '?'


def sockets(rows):
    result={}
    for row in rows.splitlines():
        fields=row.split()
        if len(fields)<5 or fields[0]!='ESTAB':
            continue
        port=int(fields[3].rsplit(':',1)[1])
        cookie=re.search(r'\bsk:([a-fA-F0-9]+)',row)
        if not cookie or port not in PORTS:
            continue
        info=dict(re.findall(r'\b(bytes_received|pmtu|rtt|rcv_space|rcv_wnd|bytes_retrans):([0-9.]+)',row))
        if 'bytes_received' in info:
            result[port,cookie[1]]={k:float(v) for k,v in info.items()}
    return result


def sample(nic):
    rows=command('ss','-HntieO','( '+' or '.join('sport = :'+str(p) for p in PORTS)+' )')
    cpu={}
    for line in Path('/proc/stat').read_text().splitlines():
        f=line.split()
        if f[0].startswith('cpu'):
            a=list(map(int,f[1:9]))
            cpu[f[0]]=(sum(a),a[3]+a[4],a[7])
    counters=Counter()
    for file in ('netstat','snmp'):
        lines=Path('/proc/net',file).read_text().splitlines()
        for names,values in zip(lines[::2],lines[1::2]):
            if names.startswith(('TcpExt:','Tcp:','Ip:')):
                counters.update(dict(zip(names.split()[1:],map(int,values.split()[1:]))))
    for line in Path('/proc/net/softnet_stat').read_text().splitlines():
        counters['softdrop']+=int(line.split()[1],16)
        counters['squeeze']+=int(line.split()[2],16)
    for k in ('rx_bytes','tx_bytes','rx_dropped','tx_dropped','rx_errors','tx_errors'):
        counters[k]=int(read(nic/'statistics'/k))
    procs={}
    for path in Path('/proc').glob('[0-9]*/stat'):
        try:
            row=path.read_text().split()
            if row[1] in ('(xray)','(nginx)','(haproxy)'):
                procs[path.parent.name,row[1]]=int(row[13])+int(row[14])
        except OSError:
            pass
    return time.monotonic(),cpu,counters,sockets(rows),procs


def interval(before,after):
    t,cpu,stats,connections,procs=after
    elapsed=t-before[0]
    diff=stats-before[2]
    busy=[]
    for core in cpu.keys() & before[1].keys():
        total,idle,stolen=[a-b for a,b in zip(cpu[core],before[1][core])]
        if core=='cpu':
            steal=100*stolen/max(total,1)
        else:
            busy.append(100*(total-idle-stolen)/max(total,1))
    usage=Counter()
    for key in procs.keys() & before[4].keys():
        usage[key[1]]+=(procs[key]-before[4][key])*100/os.sysconf('SC_CLK_TCK')/elapsed
    received=Counter()
    for key in connections.keys() & before[3].keys():
        received[key[0]]+=max(0,connections[key]['bytes_received']-before[3][key]['bytes_received'])
    factor=8e-6/elapsed
    return [round(received[p]*factor) for p in PORTS]+[round(diff[k]*factor) for k in ('rx_bytes','tx_bytes')]+[
        round(steal,1),round(max(busy,default=0)),round(usage['(nginx)']),round(usage['(xray)']),
        diff['RetransSegs'],diff['TCPTimeouts'],diff['softdrop'],diff['squeeze']]


def main():
    routes=json.loads(command('ip','-j','route','show','default') or '[]')
    if not routes or 'dev' not in routes[0]:
        raise SystemExit('DEFAULT_INTERFACE_UNKNOWN')
    nic=Path('/sys/class/net')/routes[0]['dev']
    print('kernel',platform.release(),'cpu',len(os.sched_getaffinity(0)),
          'aes',int(' aes ' in read('/proc/cpuinfo')),'mtu',read(nic/'mtu'))
    for binary in ('/usr/local/bin/xray','/usr/local/lib/lastvn-direct/xray'):
        if Path(binary).exists():
            print(binary,*command(binary,'version').split()[:2])
    for key in ('tcp_congestion_control','tcp_available_congestion_control','tcp_mtu_probing',
                'tcp_rmem','tcp_wmem','tcp_moderate_rcvbuf','tcp_notsent_lowat'):
        print(key,read(SYS/'ipv4'/key))
    print('conntrack count/max',*[read(SYS/'netfilter'/('nf_conntrack_'+k)) for k in ('count','max')])
    queues=list(nic.glob('queues/rx-*/rps_cpus'))
    print('RX queues',len(queues),'RPS masks',*[read(f) for f in queues[:8]])
    for dev in (nic.name,'lo'):
        q=json.loads(command('tc','-j','-s','qdisc','show','dev',dev) or '[]')
        print(dev,'qdisc',*[f"{item['kind']}:drops={item.get('drops','?')}" for item in q[:5]])
    rules=command('nft','-j','list','ruleset')
    if rules:
        items=json.loads(rules)['nftables']
        print('nft rules',sum('rule' in x for x in items),'NAT chains',sum(x.get('chain',{}).get('type')=='nat' for x in items))
    else:
        print('nft unavailable')
    print('Mbps 19450 19449 443 16201 NICrx NICtx | steal% busyCore% nginx% xray% | host_retrans timeouts softdrop squeeze',flush=True)
    first=old=sample(nic)
    paths={}
    for _ in range(10):
        time.sleep(2)
        new=sample(nic)
        print(*interval(old,new),flush=True)
        for key,row in new[3].items():
            if key in old[3] and row['bytes_received']>old[3][key]['bytes_received']:
                paths[key]=row
        old=new
    totals=old[2]-first[2]
    print('host deltas',*[k+'='+str(totals[k]) for k in ('rx_dropped','tx_dropped','rx_errors','tx_errors','FragFails','TCPRcvQDrop','TCPBacklogDrop','TCPMemoryPressures')])
    for port in PORTS:
        active=[v for k,v in paths.items() if k[0]==port]
        print(port,'sampled sockets',len(active),'minPMTU',min((v['pmtu'] for v in active if 'pmtu' in v),default='?'),
              'maxRTTms',max((v['rtt'] for v in active if 'rtt' in v),default='?'))
    if not paths:
        print('NO_MATCHED_TRAFFIC_OR_SS_UNAVAILABLE')


if __name__=='__main__':
    main()
