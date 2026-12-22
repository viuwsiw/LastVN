"""Read-only Linux TCP/443 aggregates. Short connections between samples are missed."""
import ipaddress
import re
import subprocess
import time
from pathlib import Path


def parse(rows):
    result = {}
    for row in rows.splitlines():
        fields = row.split()
        if len(fields) < 5 or fields[0] != 'ESTAB':
            continue
        remote, port = fields[4].rsplit(':', 1)
        peer = ipaddress.ip_address(remote.strip('[]').split('%')[0])
        if (getattr(peer, 'ipv4_mapped', None) or peer).is_loopback:
            continue
        inbound = fields[3].endswith(':443')
        if not inbound and port != '443':
            continue
        cookie = re.search(r'\bsk:([0-9a-fA-F]+)', row)
        if not cookie:
            raise RuntimeError('ss socket cookie unavailable')
        info = dict(re.findall(r'\b(bytes_received|bytes_sent|bytes_retrans):(\d+)', row))
        result[inbound, cookie[1]] = tuple(int(info.get(k, 0)) for k in
            ('bytes_received', 'bytes_sent', 'bytes_retrans'))
    if result and not any(any(v) for v in result.values()):
        print("NO_TCP_BYTE_COUNTERS_IN_SAMPLE", flush=True)
    return result


def sample():
    rows = subprocess.check_output(['ss', '-HntieO', '( sport = :443 or dport = :443 )'],
                                   text=True, timeout=5)
    rx = Path('/sys/class/net/net0/statistics/rx_bytes')
    return time.monotonic(), parse(rows), int(rx.read_text()) if rx.exists() else None


def rates(old, new):
    factor = 8e-6 / (new[0] - old[0])
    sums = {True: [0]*3, False: [0]*3}
    for key, counters in new[1].items():
        previous = old[1].get(key, (0, 0, 0))
        for i, value in enumerate(counters):
            sums[key[0]][i] += max(0, value - previous[i])
    net = max(0, new[2]-old[2]) if None not in (new[2], old[2]) else None
    return tuple(x*factor if x is not None else None for x in
                 (net, *sums[True], *sums[False][1:]))


def main():
    old = sample()
    print('START UPLOAD NOW | Mbps: net0-RX in443-RX in443-TX in443-reTX out443-TX out443-reTX', flush=True)
    peak = 0
    triggered = None
    start = old[0]
    while True:
        time.sleep(2)
        new = sample()
        values = rates(old, new)
        old = new
        peak = max(peak, values[1])
        if triggered is None and values[1] >= 100:
            triggered = new[0]
            print('IN443_RX_OVER_100')
        print(f'{new[0]-start:3.0f}s', *(f'{x:7.2f}' if x is not None else '    n/a' for x in values), flush=True)
        if new[0] - (triggered or start) >= (30 if triggered else 90):
            break
    print(f'PEAK_IN443_RX={peak:.2f} Mbps', 'BELOW_100' if triggered is None else 'DONE')


if __name__ == '__main__':
    main()
