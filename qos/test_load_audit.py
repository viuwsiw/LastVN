import contextlib
from io import StringIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import load_audit as audit


def classes(rate=1, total=1000, drops=0):
    rows = []
    for minor in (0x100, 0x101, 0x103):
        opts = dict(rate=rate * 125000, ceil=24000 * 125000, quantum=131072 if minor > 0x101 else 65536)
        details = dict(bytes=total if minor & 1 else 1000, backlog=2048, drops=drops)
        if minor == 0x103:
            row = dict(kind='htb', options=opts, stats=details)
        else:
            row = dict(**details, **{'class': 'htb'}, **opts)
        rows.append(dict(row, handle=f'ab00:{minor:x}'))
    rows.append(dict(kind='htb', handle='ab00:1'))
    return audit.classes(rows)


def tcp(total, drops=0):
    line = ('ESTAB 0 0 [::1]:{} [::1]:44333 ino:0 sk:{} cgroup:/foo '
            'rtt:50.0/2.5 mss:1400 cwnd:100 bytes_acked:{} bytes_retrans:{} snd_wnd:4000000')
    return audit.sockets('\n'.join(line.format(p, i, total, drops)
                                   for i, p in enumerate([19449, 19450, 16201, 443, 19443, 777])))


class Audit(unittest.TestCase):
    cfg = dict(pool=24000, cir=1500, pir=24000, shared=True)
    limits = {'private': dict(port=16100, mbps=1550),
              'other': dict(port=16101, blocked=True, mbps=5)}

    def test_runtime_not_disk(self):
        for tree, expected in [(classes(), 'DEMAND_1'), (classes(rate=1500), 'CONFIGURED_CIR'),
                               (classes(rate=12), 'OTHER_RATE'), ({}, 'ABSENT')]:
            with contextlib.redirect_stdout(StringIO()) as out, patch.object(Path,'read_text',return_value='1 2 3'):
                audit.describe(self.cfg, self.limits, tree, 16100)
            self.assertIn('HTB ' + expected, out.getvalue())
            self.assertIn('accounts 1 capped 1', out.getvalue())
            self.assertIn('missing 0 extra 1' if tree else 'missing 2 extra 0', out.getvalue())
            self.assertNotIn('16100', out.getvalue())
            self.assertNotIn('private', out.getvalue())

    def test_htb_direction_and_counters(self):
        old, cur = classes(), classes(total=75001000, drops=2)
        self.assertEqual(audit.tc_delta(old, cur, 1, 16100), (2, 0, 1200, 600, 6, 2, 24000))
        self.assertEqual(audit.tc_delta(cur, old, 1, 16100)[:5], (0, 0, 0, 0, 0))
        self.assertIsNone(audit.tc_delta({}, cur, 1, None)[3])

    def test_tcp_window_and_cookie(self):
        old, cur = tcp(100), tcp(75000100, 125000)
        self.assertEqual(len(old), 5)
        del old['WS1', '0']
        ack, retx, peak = audit.tcp_delta(old, cur, 1)
        self.assertEqual((ack['WS1'], ack['WS2'], retx['TLS443']), (0, 600, 1))
        rate, rtt, cwnd, window = peak['TLS1']
        self.assertEqual((rate, rtt, window), (600, 50, 640))
        self.assertAlmostEqual(cwnd, 22.4)
        self.assertNotIn('::1', repr(cur))

    def test_core_and_steal(self):
        self.assertEqual(audit.cpu_delta({'cpu1': (0,) * 8}, {'cpu1': (80, 0, 0, 10, 0, 0, 0, 10)}),
                         (80, 10))
        self.assertEqual(audit.cpu_delta({}, {}), (None, None))

    def test_no_identifiers_in_summary(self):
        a = (0, classes(), tcp(0), {}, (('pid','start'), 0), {})
        b = (1, classes(total=75001000), tcp(75000000), {}, (('pid','start'), 0.9), {})
        with patch.object(Path, 'is_file', return_value=True), patch.object(
            Path, 'read_bytes', side_effect=[json.dumps(self.cfg), json.dumps(self.limits)]), patch.object(
            audit, 'snapshot', side_effect=[a, b]), patch.object(audit.time, 'sleep'), contextlib.redirect_stdout(StringIO()) as out:
            with patch.object(Path,'read_text',return_value='1 2 3'):
                audit.watch(1, 1, 16100)
        log = out.getvalue()
        self.assertIn('END_LOAD_AUDIT', log)
        self.assertIn('NA 90.0 600.0 600.0', log)
        for secret in ('16100', 'private', '::1', 'sk:', '44333', 'pid'):
            self.assertNotIn(secret, log)

    def test_worker_cpu_restarts(self):
        old = {(b'xray',1,10):2,(b'xray',2,2):1,(b'nginx',3,2):1}
        new = {(b'xray',1,10):4,(b'xray',2,2):2,(b'nginx',3,3):3}
        self.assertEqual(audit.worker_delta(old,new,2),(150,None))
        with patch.object(audit, 'command', side_effect=FileNotFoundError):
            self.assertIsNone(audit.meter())


if __name__ == '__main__':
    unittest.main()
