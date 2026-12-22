"""Host-wide counters only. No addresses, account identifiers or payloads."""
from pathlib import Path
import time
from tcp_watch import totals


def read():
    net = {}
    for line in Path('/proc/net/dev').read_text().splitlines()[2:]:
        name, fields = line.strip().rsplit(':', 1)
        if name != 'lo':
            data = list(map(int, fields.split()))
            net[name] = tuple(data[i] for i in (0, 8, 3, 11))
    cpu = list(map(int, Path('/proc/stat').read_text().splitlines()[0].split()[1:9]))
    return time.monotonic(), net, totals()[:2], (sum(cpu), cpu[3], cpu[7])


def delta(a, b):
    return [max(0, y-x) for x, y in zip(a, b)]


def report(a, b):
    elapsed = b[0]-a[0]
    total, idle, steal = delta(a[3], b[3])
    timeout, retrans = delta(a[2], b[2])
    print(f'host timeout={timeout} retrans={retrans} idle={100*idle/max(total,1):.1f}% steal={100*steal/max(total,1):.1f}%')
    for name in sorted(a[1].keys() & b[1].keys()):
        rx, tx, rd, td = delta(a[1][name], b[1][name])
        if rx or tx or rd or td:
            print(f'{name} RX={rx*8/elapsed/1e6:.1f} TX={tx*8/elapsed/1e6:.1f} Mbps drops={rd}/{td}', flush=True)


if __name__ == '__main__':
    prev = read()
    for i in range(12):
        time.sleep(5)
        now = read()
        print(f'window {i+1}/12', flush=True)
        report(prev, now)
        prev = now
