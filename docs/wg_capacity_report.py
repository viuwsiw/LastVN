"""Regenerate median throughput and diagnostics for the matched capacity series."""
from collections import Counter
import csv
from pathlib import Path
from statistics import median, quantiles

ROOT = Path(__file__).parent
with (ROOT / 'wg-capacity-validation.csv').open(encoding='ascii') as f:
    data = list(csv.DictReader(f))

modes = ['w1280', 'w16384', 'b16384']
tests = dict(short=6, long=2, reverse=2, duplex_de=2, duplex_ru=2, burst=6, recovery=2)
print('RTT channel mode short long reverse duplex_de duplex_ru burst burst_p95 n de_cpu ru_cpu sockdrop retrans recovery_ms')
for rtt in ['20', '50']:
    for channel in ['clean', 'loss']:
        for path in modes:
            rows = [r for r in data if (r['rtt'], r['channel'], r['path']) == (rtt, channel, path)]
            assert len({r['job'] for r in rows}) == 2
            for order in ['forward', 'reverse']:
                assert Counter(r['work'] for r in rows if r['order'] == order) == tests
            for r in rows:
                if r['work'] in ('burst', 'recovery'):
                    continue
                assert int(r['de_buf']) == int(r['ru_buf']) == (2 if path == 'b16384' else 1) * 1048576

            def mid(test, field):
                return round(median(float(r[field]) for r in rows if r['work'] == test), 2)

            times = [float(t) for r in rows if r['work'] == 'burst' for t in r['probes'].split()]
            assert len(times) == sum(int(r['samples']) for r in rows if r['work'] == 'burst')
            print(rtt, channel, path,
                  *(mid(t, 'mbps') for t in tests if t != 'recovery'),
                  round(quantiles(times, n=20, method='inclusive')[18], 1), len(times),
                  *(mid('long', field) for field in ('de', 'ru', 'sockdrop', 'retrans')),
                  mid('recovery', 'elapsed'))
