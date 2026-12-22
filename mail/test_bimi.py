import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
import xml.etree.ElementTree as ET
from mail import bimi
import domain

LOGO=Path(__file__).with_name('bimi.svg').read_bytes()

class BIMI(unittest.TestCase):
    def test_asset(self):
        svg=ET.fromstring(LOGO)
        self.assertEqual(svg.attrib,dict(version='1.2',baseProfile='tiny-ps',viewBox='-72 -72 400 400'))
        self.assertEqual([x.tag.split('}')[-1] for x in svg],['title','rect','path'])
        self.assertLess(len(LOGO),32768)
        self.assertIn(svg[2].get('d'),(Path(__file__).resolve().parents[1]/'portal/portal.html').read_text())

    def test_route(self):
        new=bimi.site(domain.TLS)
        self.assertEqual(bimi.site(new),new)
        self.assertEqual(new.replace(bimi.ROUTE,''),domain.TLS)
        with self.assertRaises(ValueError):
            bimi.site(new.replace('image/svg+xml','text/plain'))

    def test_rollback(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            conf=root/'lastvn-domain.conf'
            conf.write_text(domain.TLS)
            with patch.multiple(bimi,APP=root,NG=root),patch.object(bimi,'reload_nginx') as reload,patch.object(bimi,'verify',side_effect=RuntimeError):
                with self.assertRaises(RuntimeError):
                    bimi.install(LOGO)
                self.assertEqual(reload.call_count,2)
                self.assertFalse((root/'bimi.svg').exists())
                self.assertEqual(conf.read_text(),domain.TLS)
