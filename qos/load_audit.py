"""Passive DE load samples. No writes, traffic generation or client identifiers."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time


PORTS = {19449: 'WS1', 16201: 'WS2', 19450: 'TLS1', 443: 'TLS443', 19443: 'TLS19443'}
TCP = re.compile(r'\b(bytes_acked|bytes_retrans|cwnd|mss|snd_wnd|rtt):(\d+(?:\.\d+)?)')
READY = Path('/run/lastvn-hq/ready')


def command(*args):
    return subprocess.check_output(args, timeout=5, text=True, stderr=subprocess.DEVNULL)


def sockets(rows):
    # Keep counters for only one interval. No addresses, PIDs or port pairs.
    result = {}
    for row in rows.splitlines():
        fields = row.split()
        if len(fields) < 5 or fields[0] != 'ESTAB':
            continue
        group = PORTS.get(int(fields[3].rsplit(':', 1)[1]))
        cookie = re.search(r'\bsk:([\da-fA-F]+)', row)
        if group and cookie:
            data = {k: float(v) for k, v in TCP.findall(row)}
            if 'bytes_acked' in data:
                result[group, cookie[1]] = data
    return result


def tcp_delta(old, new, dt):
    # Short-lived sockets and any pre-existing bytes on new sockets excluded.
    ack, retx, peak = Counter(), Counter(), {}
    for key in old.keys() & new.keys():
        name, _ = key
        a, b = old[key], new[key]
        rate = max(0, b['bytes_acked'] - a['bytes_acked']) * 8e-6 / dt
        ack[name] += rate
        retx[name] += max(0, b.get('bytes_retrans', 0) - a.get('bytes_retrans', 0)) * 8e-6 / dt
        if name.startswith('TLS') and rate > peak.get(name, (0,))[0]:
            # Indicative window bounds of the busiest surviving connection.
            rtt = b.get('rtt', 0)
            scale = .008 / rtt if rtt else 0
            peak[name] = (rate, rtt, b.get('mss', 0) * b.get('cwnd', 0) * scale,
                          b.get('snd_wnd', 0) * scale)
    return ack, retx, peak


def classes(rows):
    result = {}
    accounts = {int(r['handle'][5:],16)-0x2000+16100:r.get('options',r)['rate']/125000
                for r in rows if re.fullmatch(r'ab00:2[0-3][0-9a-f]{2}',r.get('handle',''))
                and r.get('class',r.get('kind'))=='htb' and r.get('parent')=='ab00:1'}
    for row in rows:
        handle = row.get('handle', '')
        if row.get('class', row.get('kind')) != 'htb' or not handle.startswith('ab00:'):
            continue
        minor = int(handle[5:], 16)
        if not 0x100 <= minor < 0x100 + 2000:
            continue
        port, down = divmod(minor - 0x100, 2)
        opts = row.get('options', row)
        stats = row.get('stats', row)
        result[16100 + port, down] = dict(
            account=accounts.get(16100+port) if row.get('parent')==f'ab00:{0x2000+port:x}' else None,
            rate=opts['rate'] / 125000, ceil=opts['ceil'] / 125000,
            quantum=opts.get('quantum'), bytes=stats['bytes'],
            drops=stats.get('drops', 0), backlog=stats.get('backlog', 0))
    return result


def span(values):
    v = [x for x in values if x is not None]
    return f'{min(v):g}..{max(v):g}' if v else 'NA'


def describe(cfg, limits, tree, selected):
    caps = {s['port']: s.get('mbps', 0) for s in limits.values() if not s.get('blocked')}
    expected = {(p, d) for p in caps for d in (0, 1)}
    rates = {row['rate'] for row in tree.values()}
    parents = [r['account'] for r in tree.values() if r['account'] is not None]
    mode = ('ABSENT' if not tree else 'SMART' if len(parents)==len(tree) else
            'PARTIAL_SMART' if parents else 'DEMAND_1' if rates == {1}
            else 'CONFIGURED_CIR' if rates == {cfg['cir']} else 'OTHER_RATE')
    print('CONFIG pool/cir/pir', cfg['pool'], cfg['cir'], cfg['pir'], 'shared', cfg['shared'],
          'accounts', len(caps), 'capped', sum(v > 0 for v in caps.values()),
          'caps_Mbps', span(v for v in caps.values() if v))
    print('HTB', mode, 'ready', int(READY.exists()), 'missing', len(expected - tree.keys()),
          'extra', len(tree.keys() - expected), 'rate', span(rates),
          'ceil', span(r['ceil'] for r in tree.values()),
          'quantum', span(r['quantum'] for r in tree.values()))
    if parents:
        print('Account target/rate_Mbps', cfg.get('target_mbps','NA'), span(parents))
    print('TCP wmem_max/rmem_max', *(Path('/proc/sys/net/ipv4/tcp_'+k).read_text().split()[-1]
                                     for k in ('wmem','rmem')), 'cc',
          Path('/proc/sys/net/ipv4/tcp_congestion_control').read_text().strip())
    if selected:
        if selected not in caps:
            raise SystemExit('METER_NOT_ENABLED')
        print('SELECTED cap_Mbps', caps[selected] or 'unlimited', 'down_ceil_Mbps',
              tree.get((selected, 1), {}).get('ceil', 'NA'))


def tc_delta(old, new, dt, selected):
    load = [0., 0.]
    active, drops, backlog, down = set(), 0, 0, {}
    for key in old.keys() & new.keys():
        p, direction = key
        a, b = old[key], new[key]
        speed = max(0, b['bytes'] - a['bytes']) * 8e-6 / dt
        load[direction] += speed
        if speed >= 1:
            active.add(p)
        if direction:
            down[p] = speed
        drops += max(0, b['drops'] - a['drops'])
        backlog = max(backlog, b['backlog'])
    focus = down.get(selected) if selected else max(down.values(), default=None)
    return (len(active), *load, focus, drops, backlog / 1024,
            new.get((selected, 1), {}).get('ceil') if selected else
            min((r['ceil'] for (p, d), r in new.items() if d), default=None))


def cpu():
    return {f[0]: tuple(map(int, f[1:9])) for f in map(str.split, Path('/proc/stat').read_text().splitlines())
            if f and re.fullmatch('cpu[0-9]+', f[0])}


def cpu_delta(old, new):
    cores = []
    for k in old.keys() & new.keys():
        delta = [y - x for x, y in zip(old[k], new[k])]
        if sum(delta) > 0 and min(delta) >= 0:
            cores.append((100 * (sum(delta) - delta[3] - delta[4] - delta[7]) / sum(delta),
                          100 * delta[7] / sum(delta)))
    return tuple(map(max, zip(*cores))) if cores else (None, None)


def meter():
    try:
        pid = int(command('systemctl', 'show', '-p', 'MainPID', '--value', 'lastos-limits'))
        if pid > 1:
            fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
            return (pid, fields[19]), (int(fields[11]) + int(fields[12])) / os.sysconf('SC_CLK_TCK')
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        return None  # restart between systemctl and /proc


def workers():
    # Read stat only. Never read a worker's environment or command line.
    result = {}
    hz = os.sysconf('SC_CLK_TCK')
    for path in Path('/proc').glob('[0-9]*/stat'):
        try:
            raw = path.read_bytes()
            name, details = raw.split(b'(', 1)[1].rsplit(b')', 1)
            if name not in (b'xray', b'nginx'):
                continue
            f = details.split()
            result[name, path.parent.name, f[19]] = (int(f[11]) + int(f[12])) / hz
        except (OSError, ValueError, IndexError):
            continue
    return result


def worker_delta(old, new, dt):
    seen = Counter()
    for key in old.keys() & new.keys():
        seen[key[0]] += 100 * max(0, new[key]-old[key]) / dt
    return seen.get(b'xray'), seen.get(b'nginx')


def tcp_snapshot():
    mask = '( ' + ' or '.join(f'sport = :{p}' for p in PORTS) + ' )'
    return sockets(command('ss', '-HntieO', mask))


def snapshot():
    tree = classes(json.loads(command('tc', '-s', '-d', '-j', 'class', 'show', 'dev', 'lo')))
    stamp = time.monotonic()
    return stamp, tree, tcp_snapshot(), cpu(), meter(), workers()


def display(values):
    return ' '.join('NA' if v is None else f'{v:.1f}' for v in values)


def watch(seconds, interval, selected):
    if not Path('/etc/lastvn-central-de').is_file():
        raise SystemExit('DE_ONLY')
    cfg = json.loads(Path('/etc/lastvn-hq.json').read_bytes())
    limits = json.loads(Path('/etc/lastos-limits.json').read_bytes())
    old = snapshot()
    describe(cfg, limits, old[1], selected)
    del limits
    start = old[0]
    peak, high = {}, Counter()
    print('Mbps. WS1/2 = backend TX. TLS ports may be shared. Surviving TCP sockets only.')
    print('sec active HQup HQdown', 'selectedDown' if selected else 'maxDown',
          'drops peakQueueKiB', 'selectedCeil' if selected else 'minDownCeil',
          'WS1 WS2 TLS1 TLS443 TLS19443 TLSreTx busiestCore% steal% meterCore% xrayCPU% nginxCPU%',
          'accountRateMbps', flush=True)
    while old[0] - start < seconds:
        time.sleep(min(interval, start + seconds - old[0]))
        cur = snapshot()
        dt = cur[0] - old[0]
        ack, retx, top = tcp_delta(old[2], cur[2], dt)
        for group, row in top.items():
            if row[0] > peak.get(group, (0,))[0]:
                peak[group] = row
        process = None
        if cur[4] and old[4] and cur[4][0] == old[4][0]:
            process = 100 * (cur[4][1] - old[4][1]) / dt
        stats = tc_delta(old[1], cur[1], dt, selected)
        busy, steal = cpu_delta(old[3], cur[3])
        xray, nginx = worker_delta(old[5],cur[5],dt)
        for key, value in [('core', busy), ('meter', process), ('WS1', ack['WS1']), ('WS2', ack['WS2']),
                           ('xray',xray), ('nginx',nginx)]:
            if value is not None:
                high[key] = max(high[key], value)
        print(round(cur[0] - start), display((*stats, *(ack[g] for g in PORTS.values()),
              sum(v for k, v in retx.items() if k.startswith('TLS')), busy, steal, process, xray, nginx)),
              span(r.get('account') for (p,d),r in cur[1].items() if d and (not selected or p==selected)), flush=True)
        old = cur
    print('PEAK core% meterCore% WS1 WS2 xrayCPU% nginxCPU%',
          display(high.get(k) for k in ('core','meter','WS1','WS2','xray','nginx')))
    for group, values in sorted(peak.items()):
        print(group, 'peakSingleMbps rttMs cwndMbps sndWndMbps (0=unknown)', display(values))
    print('END_LOAD_AUDIT')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seconds', type=int, default=60)
    parser.add_argument('--interval', type=int, default=3)
    parser.add_argument('--port', type=int, help='optional local LastOS meter number')
    args = parser.parse_args()
    if not 1 <= args.interval <= args.seconds <= 3600 or (args.port is not None and not 16100 <= args.port < 17100):
        sys.exit('INVALID_SAMPLE_OPTIONS')
    try:
        watch(args.seconds, args.interval, args.port)
    except (OSError, ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError) as err:
        raise SystemExit('LOAD_AUDIT_FAILED ' + type(err).__name__) from None
