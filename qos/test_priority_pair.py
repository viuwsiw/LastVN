import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import hq
import priority_pair as pair


class Priority(unittest.TestCase):
    def test_patch(self):
        new=Path(hq.__file__).read_text()
        old=new.replace(pair.NEW_PLAN,pair.OLD_PLAN).replace(pair.NEW_WEIGHT,pair.OLD_WEIGHT)
        self.assertEqual(pair.patch(old),new)
        self.assertEqual(pair.patch(new),new)

    def test_weight(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            (root/'policy').write_text(json.dumps(dict(link=25000,pool=24000,cir=10,pir=24000,
                                                        reserve=1000,shared=False,interval=3)))
            (root/'x').write_text('{}')
            limits={name:dict(port=16100+i) for i,name in enumerate((*pair.NAMES,'normal'))}
            with patch.multiple(hq,POLICY=root/'policy',XRAY=root/'x',LIMITS=root/'limits'),patch.object(
                    hq,'accounts',return_value=[16100,16101,16102]),patch.object(hq,'htb') as tc:
                for blocked in (False,True):
                    limits['notebook_anton']['blocked']=blocked
                    (root/'limits').write_text(json.dumps(limits))
                    (cfg,ports),_=hq.plan()
                    for port in ports:
                        for direction in (0,1):
                            hq.account_htb(cfg,'2',hq.leaf(port,direction),1,24000,'change')
                            preferred=port==16100 or (port==16101 and not blocked)
                            self.assertEqual(tc.call_args.args[-1],131072 if preferred else 65536)
