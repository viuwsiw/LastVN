import unittest
import ws_direction as w


class Direction(unittest.TestCase):
    def test_sides(self):
        def sample(t):
            rows=[]
            for port,peer,tag in [(19450,'192.0.2.1','a'),(19449,'127.0.0.1','b'),(50001,'[::ffff:127.0.0.1]','c'),(50002,'8.8.8.8','d')]:
                rows.append(f'ESTAB 1024 2048 127.0.0.1:{port} {peer}:443 users:(("xray",pid=1,fd=1)) sk:{tag} bytes_received:{100+t*50000000} bytes_acked:{t*125000} bytes_retrans:{t*12500}')
            return t,w.parse('\n'.join(rows)),2*t,5*t
        row=w.diff(sample(0),sample(1))
        self.assertAlmostEqual(w.peak(row),400)
        for group in ('ws1','local1','wan'):
            self.assertAlmostEqual(row[group,'bytes_received'],400)
            self.assertAlmostEqual(row[group,'bytes_acked'],1)
            self.assertAlmostEqual(row[group,'bytes_retrans'],.1)
            self.assertEqual(row[group,'recvq'],1)
        self.assertEqual((row['squeeze'],row['drop']),(2,5))

    def test_skip_download_and_new_sockets(self):
        def data(t):
            return w.parse(f'ESTAB 0 0 [::1]:16201 [::1]:51234 sk:a bytes_received:100 bytes_acked:{t*100000000}')
        self.assertEqual(w.peak(w.diff((0,data(0),0,0),(1,data(1),0,0))),0)
        self.assertEqual(w.peak(w.diff((0,{},0,0),(1,data(1),0,0))),0)

    def test_missing_stats_are_not_zero(self):
        with self.assertRaisesRegex(RuntimeError,'SS_BYTE_COUNTERS_UNAVAILABLE'):
            w.parse('ESTAB 0 0 127.0.0.1:19450 127.0.0.1:60032 sk:29ea43dc rto:0.2')
