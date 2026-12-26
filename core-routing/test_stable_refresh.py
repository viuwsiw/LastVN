import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock
import stable_refresh as fix


class Refresh(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.sub = self.root/'handler'
        self.src = ("label = 'WebSocket 2 ⚡⚡ (AdBlock YT)'\nSTABLE_APPROVED = " +
                    repr(['a'*64]) + "\nif digest in STABLE_APPROVED: pass\n").encode()
        self.sub.write_bytes(self.src)
        ordinary = ('text/plain', b'links')
        profile = json.dumps([dict(remarks='🇩🇪 LastVN | Stable')]).encode()
        self.api = dict(SUB=self.sub, prepare=lambda: ({'b'*64}, {'one': (ordinary, profile)}),
                        save=self.sub.write_bytes, restart=Mock(), ordinary=lambda x:x,
                        fetch=lambda token, incy=False: ('application/json', profile) if incy else ordinary)

    def test_only_approvals(self):
        fix.refresh(self.api,'check',self.root)
        self.assertEqual(self.sub.read_bytes(), self.src)
        fix.refresh(self.api,'apply',self.root)
        fix.refresh(self.api,'apply',self.root)
        self.assertEqual(self.sub.read_bytes(), self.src.replace(b'a'*64,b'b'*64))
        self.api['restart'].assert_called_once()

    def test_restore(self):
        self.api['fetch'] = lambda *args: ('text/plain', b'links')
        with self.assertRaisesRegex(RuntimeError,'INCY_MISMATCH'):
            fix.refresh(self.api,'apply',self.root)
        self.assertEqual(self.sub.read_bytes(),self.src)
        self.assertEqual(self.api['restart'].call_count,2)

    def test_unknown_generator(self):
        with self.assertRaises(RuntimeError):
            fix.update(b'pass', {'b'*64})
