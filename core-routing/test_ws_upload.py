import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import ws_upload as ws


class Update(unittest.TestCase):
    def setUp(self):
        self.cfg = dict(inbounds=[dict(listen='127.0.0.1', port=19449,
                        streamSettings=dict(network='ws'),settings=dict(clients=[]))],
                        outbounds=[dict(tag='direct', protocol='freedom')])

    def test_roundtrip(self):
        self.assertTrue(ws.change(self.cfg))
        self.assertFalse(ws.change(self.cfg))
        self.cfg['inbounds'][0]['settings']['clients'].append('synced')
        self.assertTrue(ws.change(self.cfg, True))
        self.assertNotIn('streamSettings', self.cfg['outbounds'][0])
        self.assertEqual(self.cfg['inbounds'][0]['settings']['clients'], ['synced'])

    def test_custom(self):
        self.cfg['outbounds'][0]['streamSettings'] = {}
        with self.assertRaises(ValueError):
            ws.change(self.cfg)

    def test_restart_failure(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            config = root/'config.json'
            backup = root/'backup'
            original = json.dumps(self.cfg).encode()
            config.write_bytes(original)
            with patch.multiple(ws, ROOT=root, CONFIG=config, BACKUP=backup), \
                 patch.object(Path,'read_text',side_effect=['de','131072']), \
                 patch.object(ws,'restart',side_effect=[RuntimeError,None]):
                with self.assertRaises(RuntimeError):
                    ws.deploy(False)
                self.assertEqual(config.read_bytes(),original)
                self.assertFalse(backup.exists())
