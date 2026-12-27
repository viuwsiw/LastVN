"""Measure goodput at receiver, inner RTT and process/kernel counters per direction."""
import json
import math
import os
from pathlib import Path
import re
import signal
import subprocess as sp
import sys
import time

mode, target, *pids = sys.argv[1:]
hz = os.sysconf('SC_CLK_TCK')


def sample(pid):
    proc = Path('/proc') / pid
    ticks = sum(map(int, (proc/'stat').read_text().rsplit(')', 1)[1].split()[11:13]))
    head, row = [s.split() for s in (proc/'net/snmp').read_text().splitlines() if s.startswith('Udp:')]
    errors = int(row[head.index('RcvbufErrors')])
    dev = (proc/'net/dev').read_text().split('lv-ru6:')[1].splitlines()[0].split()
    # Exactly one connected IPv4 loopback relay socket per lab namespace.
    rows = (proc/'net/udp').read_text().splitlines()[1:]
    relay, = [s.split() for s in rows if s.split()[2] == f'0100007F:{51877:04X}']
    return (ticks / hz, errors, int(dev[1]) + int(dev[9]), int(dev[3]) + int(dev[11]),
            int(relay[-1]), relay[9])


def run(reverse):
    cmd = ['iperf3', '-6', '-c', target, '-P', str(streams), '-O', '1', '-t', '5', '-J']
    ping = sp.Popen(['ping', '-6', '-i', '.05', '-n', target], stdout=sp.PIPE, text=True)
    try:
        before = list(map(sample, pids))
        t = time.monotonic()
        test = sp.run(cmd + (['-R'] if reverse else []), text=True, stdout=sp.PIPE, timeout=30)
        elapsed = time.monotonic() - t
        after = list(map(sample, pids))
    finally:
        ping.send_signal(signal.SIGINT)
        out = ping.communicate(timeout=5)[0]
    stats = json.loads(test.stdout)
    if test.returncode or 'error' in stats:
        raise RuntimeError(stats.get('error', test.returncode))
    end = stats['end']
    rtt = sorted(map(float, re.findall(r'time[=<]([\d.]+) ms', out)))
    sent = int(re.search(r'(\d+) packets transmitted', out)[1])
    assert len(rtt) >= 20 and end['sum_received']['seconds'] >= 4
    result = dict(mode=mode, streams=streams, direction='RU_DE' if reverse else 'DE_RU',
                  mbps=round(end['sum_received']['bits_per_second']/1e6, 1),
                  retrans=end['sum_sent']['retransmits'], probes=len(rtt),
                  missed=sent-len(rtt), p95=rtt[math.ceil(.95*len(rtt))-1],
                  max_ms=rtt[-1])
    for name, old, new in zip(('de', 'ru', 'ngx'), before, after):
        result[name+'_cpu'] = round((new[0]-old[0])*100/elapsed, 1)
        if name != 'ngx':
            assert new[5] == old[5], 'relay socket changed during measurement'
            result[name+'_relay_drops'] = new[4]-old[4]
            result[name+'_udp_errors'] = new[1]-old[1]
            result[name+'_pps'] = round((new[2]-old[2])/elapsed)
            result[name+'_wg_drops'] = new[3]-old[3]
    print('SINGLE' if streams == 1 and pids else 'BULK', json.dumps(result), flush=True)


for streams in ([4, 1] if pids else [1]):
    run(False)
    time.sleep(.4)
    run(True)
