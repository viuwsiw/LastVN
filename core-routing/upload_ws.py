"""Read-only, per-listener TCP payload estimates. No client addresses in reports."""
import re
import subprocess
import time
from pathlib import Path


def ports(profile=Path('/etc/lastvn-direct-ws/profile.tsv')):
    direct = int(profile.read_text().split('\t')[1]) if profile.exists() else 19450
    if not 1 <= direct <= 65535:
        raise ValueError('invalid WS port')
    return tuple(dict.fromkeys((direct, 19449, 443, 19443, 16201)))


def parse(rows, listeners):
    result = {}
    for row in rows.splitlines():
        fields = row.split()
        if len(fields) < 5 or fields[0] != 'ESTAB':
            continue
        port = int(fields[3].rsplit(':', 1)[1])
        if port not in listeners:
            continue
        cookie = re.search(r'\bsk:([0-9a-fA-F]+)', row)
        if not cookie:
            raise RuntimeError('No socket cookies in ss')
        info = dict(re.findall(r'\b(bytes_received|bytes_sent|bytes_retrans):(\d+)', row))
        result[port, cookie[1]] = tuple(int(info.get(k, 0)) for k in
                                        ('bytes_received', 'bytes_sent', 'bytes_retrans'))
    return result


def sample(listeners):
    expr = '( ' + ' or '.join(f'sport = :{p}' for p in listeners) + ' )'
    rows = subprocess.check_output(['ss', '-HntieO', expr], text=True, timeout=5)
    return time.monotonic(), parse(rows, listeners)


def rates(old, new, listeners):
    factor = 8e-6 / (new[0] - old[0])
    sums = {p: [0, 0, 0] for p in listeners}
    for key, values in new[1].items():
        before = old[1].get(key, (0, 0, 0))
        for i, value in enumerate(values):
            sums[key[0]][i] += max(0, value-before[i])
    return {p: tuple(x*factor for x in v) for p,v in sums.items()}


def main():
    listeners = ports()
    prev = sample(listeners)
    start = prev[0]
    history = []
    print('START SPEEDTEST | Mbps UP/DOWN per port (all users)', flush=True)
    print(' sec', *(f'{p:>12}' for p in listeners), flush=True)
    while prev[0]-start < 75:
        time.sleep(1)
        now = sample(listeners)
        data = rates(prev, now, listeners)
        history.append(data)
        prev = now
        if max(max(v[:2]) for v in data.values()) >= 20:
            print(f'{now[0]-start:4.0f}', *(f'{u:6.0f}/{d:<5.0f}' for u,d,_ in data.values()), flush=True)
    print('Port | strongest 10s mean UP | first/middle/last 3s UP | peak DOWN Mbps')
    for p in listeners:
        up = [x[p][0] for x in history]
        block = max((up[i:i+10] for i in range(max(1,len(up)-9))), key=sum)
        parts = [block[:3],block[3:6],block[-3:]]
        print(p, round(sum(block)/len(block)), [round(sum(b)/len(b)) if b else None for b in parts],
              round(max(x[p][1] for x in history)))
    if not any(any(v[0] or v[1] for v in x.values()) for x in history):
        print('NO_BYTE_COUNTERS_OR_NO_TRAFFIC')


if __name__ == '__main__':
    main()
