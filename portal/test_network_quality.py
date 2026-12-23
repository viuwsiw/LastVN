"""Synthetic metrics and disposable portal accounts only."""
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch, Mock

import network_quality as net
import portal
import live_admin


def socket_line(peer='8.8.8.8',port=2443,sent=300,retry=20):
    return f'0 0 0.0.0.0:{port} {peer}:4000 sk:a1 rtt:24.2/3.5 bytes_sent:{sent} bytes_retrans:{retry}'


class Quality(unittest.TestCase):
    def setUp(self):
        for table in (net.reports,net.snapshots,net.tickets):
            table.clear()
            self.addCleanup(table.clear)

    def test_tcp_deltas(self):
        previous,first=net.summarize([socket_line()],{})
        self.assertIsNone(first[0]['repeat'])
        _,rows=net.summarize([socket_line(sent=500,retry=30),socket_line(port=22),
                              socket_line('127.0.0.1'),socket_line('[::ffff:10.0.0.1]')],previous)
        self.assertEqual(rows,[dict(group='TCP 2443',sockets=1,rtt=24.2,repeat=5)])
        _,rows=net.summarize([socket_line(sent=10,retry=0)],previous)
        self.assertIsNone(rows[0]['repeat'])
        self.assertNotIn('8.8.8.8',repr((previous,rows)))

    def test_asn_threshold(self):
        resolver=Mock()
        resolver.get.return_value={'autonomous_system_number':42}
        with patch.object(net,'asn_db',resolver):
            ips=['1.1.1.1','[2606:4700:4700::1111]','8.8.8.8']
            self.assertIsNone(net.network('198.19.0.2'))
            self.assertEqual(len(net.summarize([socket_line()]*4,{})[1]),1)
            _,groups=net.summarize([socket_line(ip) for ip in ips],{})
            self.assertIn('AS42',[g['group'] for g in groups])
            for name in ['a','b','a']:
                net.reports.append(dict(time=time.time(),name=name,asn=42,idle=20,upDelay=75,downDelay=20))
            self.assertFalse(net.report()['networks'])
            net.reports.append(dict(time=time.time(),name='c',asn=42,idle=20,upDelay=75,downDelay=20))
            self.assertEqual(net.report()['networks'],[dict(asn=42,users=3,idle=20,rise=55)])

    def test_stale(self):
        net.snapshots.append((time.time()-80,[{'group':'old'}]))
        net.reports.append(dict(time=time.time()-86401))
        self.assertFalse(net.report()['tcp'])
        self.assertFalse(net.report()['reports'])

    def test_bound_budget(self):
        key=net.issue('session','local')
        self.assertFalse(net.consume(key,'other','up',net.UPLOAD))
        self.assertFalse(net.consume(key,'session','up',net.UPLOAD+1))
        self.assertFalse(net.consume(key,'session','sid',0))
        for _ in range(8):
            self.assertTrue(net.consume(key,'session','down',0))
        self.assertFalse(net.consume(key,'session','down',0))
        net.tickets[key]['until']=0
        self.assertFalse(net.consume(key,'session','ping',0))

    def test_sharing_and_roles(self):
        tmp=self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(portal,'DATA',Path(tmp)))
        portal.init()
        db=portal.connect()
        self.addCleanup(db.close)
        with db:
            for name in ['a','b']:
                db.execute('INSERT INTO users(name) VALUES(?)',(name,))
            _,alice=portal.session(db,'a')
            _,bob=portal.session(db,'b')
        def call(cookie,op,**args):
            return portal.run(db,dict(op=op,**args),cookie,'local')[0]
        self.assertRaises(portal.Problem,call,'','net_start')
        self.assertRaises(portal.Problem,call,alice,'net_admin')
        self.assertRaises(portal.Problem,call,bob,'net_admin')
        grant=call(alice,'net_start')['grant']
        form=dict(grant=grant,idle='35',jitter='0',up='12',down='38',upDelay='132',downDelay='48')
        self.assertRaises(portal.Problem,call,alice,'net_share',**form,consent='yes')
        for mode,size in [('up',net.UPLOAD),('down',0)]+[('ping',0)]*12:
            self.assertTrue(net.consume(grant,portal.digest(alice),mode,size))
        self.assertRaises(portal.Problem,call,alice,'net_share',**form)
        form['consent']='yes'
        self.assertRaises(portal.Problem,call,bob,'net_share',**form)
        self.assertRaises(portal.Problem,call,alice,'net_share',**dict(form,up='NaN'))
        self.assertTrue(call(alice,'net_share',**form)['saved'])
        self.assertRaises(portal.Problem,call,alice,'net_share',**form)
        self.assertFalse(call(bob,'net_history',name='a')['reports'])
        self.assertEqual(call(alice,'net_history')['reports'][0]['upDelay'],132)
        self.assertNotIn(grant,net.bot_text())
        self.assertIn('132',live_admin.render(None,portal,db,123,'network')[0])
        with patch.object(portal.tg,'call'),patch.object(portal.tg,'authorized',return_value=False),patch.object(live_admin,'show') as show:
            portal.tg.dispatch(portal,db,123,'network',{'id':'x'},{'message_id':1})
            show.assert_not_called()
        for _ in range(2):
            call(alice,'net_start')
        self.assertRaises(portal.Problem,call,alice,'net_start')
