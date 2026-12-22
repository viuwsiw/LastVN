from collections import Counter
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
import ws_buffers as b
import ws_health as h


class WS(unittest.TestCase):
    def setUp(self):
        template=Path(__file__).with_name('direct-node.sh').read_text()
        self.old=template.split('cat > "$WS_NGINX" <<NGINX')[1].split('\nNGINX')[0].replace('$WS_BACKEND','19449').replace('\\$','$').encode()

    def test_scoped(self):
        new=b.tune(self.old)
        self.assertEqual(new.replace(b'64k',b'16k'),self.old)
        self.assertEqual(new.count(b'64k'),2)
        self.assertEqual(b.tune(new),new)
        for data in (self.old*2,self.old.replace(b'19449',b'16201'),self.old.replace(b'off;',b'on;')):
            self.assertRaises(RuntimeError,b.tune,data)

    def test_legacy_and_partial(self):
        size=b'        proxy_buffer_size 16k;\n'
        pool=b'        proxy_buffers 4 16k;\n'
        legacy=self.old.replace(size,b'').replace(pool,b'')
        self.assertEqual(b.tune(legacy),b.tune(self.old))
        for data in (legacy,self.old.replace(size,b''),self.old.replace(pool,b'')):
            changed=b.tune(data)
            self.assertEqual(changed.count(b'64k;'),2)
            self.assertEqual(b.tune(changed),changed)
        for data in (self.old.replace(size,size*2),self.old.replace(pool,b'        proxy_buffers 8 32k;\n')):
            self.assertRaises(RuntimeError,b.tune,data)

    def test_legacy_rollback(self):
        legacy=b''.join(line for line in self.old.splitlines(True) if b'proxy_buffer_' not in line and b'proxy_buffers' not in line)
        with tempfile.TemporaryDirectory() as d:
            site=Path(d)/'ws.conf'
            site.write_bytes(legacy)
            with patch.multiple(b,SITE=site,BACK=Path(d)/'backup'),patch.object(b,'run'),patch.object(b,'reload_nginx') as reload:
                b.deploy(False)
                b.deploy(False)
                self.assertEqual(reload.call_count,1)
                b.deploy(True)
                self.assertEqual(site.read_bytes(),legacy)

    def test_restore(self):
        with tempfile.TemporaryDirectory() as d:
            site=Path(d)/'ws.conf'
            site.write_bytes(self.old)
            with patch.multiple(b,SITE=site,BACK=Path(d)/'backup'),patch.object(b,'run'),patch.object(b,'reload_nginx') as reload:
                b.deploy(False)
                saved=site.read_bytes()
                site.write_bytes(saved+b'\n')
                self.assertRaisesRegex(RuntimeError,'LATER_CHANGE',b.deploy,True)
                site.write_bytes(saved)
                b.deploy(True)
                self.assertEqual(site.read_bytes(),self.old)
                reload.side_effect=[RuntimeError('failed'),None]
                self.assertRaisesRegex(RuntimeError,'failed',b.deploy,False)
                self.assertEqual(site.read_bytes(),self.old)

    def test_counter_scope(self):
        def sample(t,n):
            rows=f'ESTAB 0 0 127.0.0.1:19449 127.0.0.1:60000 sk:a bytes_received:{n} pmtu:1500 rtt:3.2/1'
            if t:
                rows+='\nESTAB 0 0 127.0.0.1:19450 127.0.0.1:60001 sk:b bytes_received:1000000000'
            return t,{'cpu':(t*100,t*70,t*4),'cpu0':(t*100,t*70,t*4)},Counter(),h.sockets(rows),{}
        self.assertEqual(h.interval(sample(0,100),sample(2,100000100))[:8],[0,400,0,0,0,0,4,26])
