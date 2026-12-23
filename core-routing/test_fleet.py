"""Network-free checks of the fleet metrics and routing fixtures."""
import unittest
from unittest.mock import patch
from pathlib import Path
import tempfile
import conference_lab as conf
import fleet_lab as fleet
import fleet_report as report


class Fleet(unittest.TestCase):
    def test_schedule(self):
        rows=fleet.schedule(20261223,30)
        self.assertEqual(len(rows),20)
        self.assertEqual(rows,fleet.schedule(20261223,30))
        self.assertTrue(all(10<=rate<=600 for row in rows for rate in row))
        self.assertEqual(len(set(map(tuple,rows))),20)

    def test_routes(self):
        with tempfile.TemporaryDirectory() as d:
            keys=['fixture','fixture']
            ws=fleet.lab.config(Path(d),'ws',[2],0,1,2,3,keys)
            client=dict(inbounds=[],outbounds=[],routing=dict(rules=[]))
            server=dict(inbounds=[],outbounds=[ws['outbounds'][2]])
            with patch.object(fleet.lab,'port',side_effect=range(3000,3500)):
                conf.configure(Path(d),client,server,ws,keys,1,2)
            for tag in [i['tag'] for i in client['inbounds']]:
                rules=[r for r in client['routing']['rules'] if r['inboundTag']==[tag]]
                self.assertEqual(rules[-1]['outboundTag'],'call-ws')
                if tag.startswith('call-True'):
                    self.assertEqual(rules[0]['network'],'udp')
                    self.assertEqual(rules[0]['domain'],conf.DOMAINS)
                    self.assertEqual(rules[0]['outboundTag'],'call-quic')
                else:
                    self.assertEqual(len(rules),1)

    def test_accounting(self):
        calls=[dict(domain=name,good_mbps=[2.4,1.6],missing=60,late=40,
                    p95_ms=32,jitter_ms=1) for name in conf.CALLS]
        run=dict(window=0,hybrid=False,seconds=2,rows=[],calls=calls)
        data=report.summarize(run)['zoom.us']
        self.assertEqual(data['above_2_pct'],50)
        self.assertEqual(data['good'],2)
        calls[0]['missing']=0
        self.assertRaises(ValueError,report.summarize,run)

    def test_invalid_route_marker(self):
        media=conf.Media()
        media.datagram_received(bytes(conf.SIZE),None)
        self.assertFalse(media.arrivals)
        payload=media.packet(4)[:-1]+bytes([1])
        media.datagram_received(payload,None)
        media.datagram_received(payload,None)
        self.assertEqual(list(media.arrivals),[4])
        self.assertEqual(media.routes,{1})
