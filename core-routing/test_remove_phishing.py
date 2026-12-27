import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
import remove_phishing as p


def fixture():
    rules = [dict(outboundTag=t,domain=['domain:example.org',p.REF])
             for t in ['lastvn-warning404','block','block']]
    rules += [dict(outboundTag='block',domain=['full:ads.youtube.com']),
              dict(outboundTag='ru-v4',domain=['domain:ru'])]
    return dict(routing=dict(rules=rules),inbounds=[{'port':16099}])


class Removal(unittest.TestCase):
    def test_scoped(self):
        cfg = fixture()
        data = p.strip_feed(json.dumps(cfg).encode())
        for rule in cfg['routing']['rules'][:3]:
            rule['domain'].pop()
        self.assertEqual(json.loads(data),cfg)
        self.assertEqual(p.strip_feed(data),data)

    def test_conflict(self):
        for names in ([p.REF],[],[p.REF,p.REF]):
            cfg = fixture()
            cfg['routing']['rules'][0]['domain'] = names
            self.assertRaises(RuntimeError,p.strip_feed,json.dumps(cfg).encode())

    def test_cron(self):
        line=b'15 4 * * * /usr/bin/python3 -IB /root/LastVN-warning404/core-routing/phishing.py update\n'
        keep=b'@daily /bin/true\n# '+line
        self.assertEqual(p.unschedule(keep+line),keep)
        self.assertRaises(RuntimeError,p.unschedule,line.rstrip()+b' && other\n')

    def test_install_and_recovery(self):
        for failure in (False,True):
            with tempfile.TemporaryDirectory() as d:
                root=Path(d)
                gw,asset,back=root/'gw',root/'feed',root/'snapshot'
                original=json.dumps(fixture()).encode()
                gw.write_bytes(original)
                asset.write_bytes(b'local')
                back.mkdir()
                (back/gw.name).write_bytes(b'old')
                warning=Mock()
                if failure:
                    warning.verify_gateway.side_effect=RuntimeError('probe')
                with patch.dict('sys.modules',warning_check=warning), patch.multiple(p,
                     GW=gw,ASSET=asset,BACK=back,active=Mock(return_value=True),cron=Mock(return_value=b''),
                     validate=Mock(),restart=Mock(),replace=lambda path,data,info:path.write_bytes(data)):
                    p.deploy(False)
                    self.assertEqual(gw.read_bytes(),original)
                    if failure:
                        self.assertRaisesRegex(RuntimeError,'probe',p.deploy,True)
                        self.assertEqual(gw.read_bytes(),original)
                    else:
                        p.deploy(True)
                        p.deploy(True)
                        self.assertEqual(gw.read_bytes(),p.strip_feed(original))
                    self.assertEqual(back.exists(),failure)
                    self.assertEqual(asset.exists(),failure)
