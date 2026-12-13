from pathlib import Path
import tempfile
import json
from unittest import TestCase
from unittest.mock import patch
import portal_route as p


def fixture():
    return dict(outbounds=[dict(tag='direct',protocol='freedom')],
        routing=dict(rules=[dict(user=['demo'],outboundTag='lastos-limit-demo'),
            dict(ip=['geoip:private'],outboundTag='block'),
            dict(domain=['domain:ru'],outboundTag='ru-v4')]))


class PortalRoute(TestCase):
    def test_scoped(self):
        c=fixture()
        p.configure(c)
        r=c['routing']['rules']
        self.assertEqual(r.pop(1),dict(type='field',domain=['full:lastvn.ru'],network='tcp',
                                       port='443',outboundTag=p.TAG))
        self.assertEqual(r,fixture()['routing']['rules'])
        self.assertRaises(ValueError,p.configure,c)
        self.assertRaises(ValueError,p.generator,b'unknown')
        c=fixture()
        c['routing']['rules'].reverse()
        self.assertRaises(ValueError,p.configure,c)

    def test_rollback(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            files=(root/'main',root/'gw',root/'gen')
            for f in files[:2]:
                f.write_text(json.dumps(fixture()))
            src=Path(__file__).with_name('apply.py').read_text()
            files[2].write_text('if True:\n'+src.split('"""    if any(')[1].split('\n',1)[1].split('""" + anchor')[0])
            saved=[f.read_bytes() for f in files]
            with patch.multiple(p,FILES=files,GEN=files[2],BACK=root/'back'), \
                 patch.object(p.os,'fchown'),patch.object(p.de,'ready',return_value=True),patch.object(p.de,'restart'), \
                 patch.object(p.sp,'run'),patch.object(p.sp,'check_output',return_value=b'listen 127.0.0.1:29444 ssl proxy_protocol;'), \
                 patch.object(p,'probe',side_effect=[None,RuntimeError(),None,None]), \
                 patch.object(Path,'stat',autospec=True,side_effect=self.root_stat):
                self.assertRaises(RuntimeError,p.install,'apply')
                self.assertEqual(saved,[f.read_bytes() for f in files])
                p.install('apply')
                self.assertTrue(all(p.TAG in f.read_text() for f in files))
                p.install('rollback')
                self.assertEqual(saved,[f.read_bytes() for f in files])

    def root_stat(self,path,*a,**kw):
        import os
        from types import SimpleNamespace
        st=os.stat(path)
        # Present root ownership to the installer without changing test files' owner.
        return SimpleNamespace(st_mode=st.st_mode,st_uid=0,st_gid=st.st_gid)
