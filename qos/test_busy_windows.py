import unittest

from busy_windows import windows, metrics


def sample(sec, rate):
    return {'utc':f'2026-12-29T20:55:{sec:02}Z','rx_mbps':str(rate),
            'tx_mbps':'40','tcp_sample_peak_mib':'240','available_mib':'4102',
            'TcpExt:TCPMemoryPressures':'0','TcpExt:TCPRcvQDrop':'3',
            'TcpExt:TCPBacklogDrop':'0','TcpExt:ListenDrops':'1',
            'Tcp:RetransSegs':'24','Tcp:OutSegs':'325','TcpExt:TCPTimeouts':'4'}


class Windows(unittest.TestCase):
    def test_detect(self):
        rows=[sample(0,0),sample(5,100),sample(10,550),sample(15,1),
              sample(20,251),sample(30,250)]
        rows[1]['tx_mbps']='320'
        a,b,c=list(windows(rows))
        self.assertEqual(len(b),1)
        self.assertEqual(len(c),1)
        stats=metrics(a)
        self.assertEqual((stats['rx_peak_mbps'],stats['tx_peak_mbps']),(550,320))
        self.assertEqual(stats['pressures'],0)
        self.assertEqual(stats['receive_drops'],6)
        self.assertEqual(stats['listen_drops'],2)

    def test_partial(self):
        rows=[sample(0,100),sample(5,25)]
        rows[1]['TcpExt:TCPTimeouts']=None
        self.assertEqual(list(windows(rows)),[rows[:1]])
        self.assertEqual(list(windows([],100)),[])


if __name__=='__main__':
    unittest.main()
