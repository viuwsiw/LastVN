from contextlib import closing
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from auth import Auth
from scheduled import snapshot, Deferred, restore


class BackupTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        self.db = Auth(root/'test.db').db
        self.addCleanup(self.db.close)
        self.dest = root/'latest.enc'
        self.metrics = root/'lastvn.prom'
        self.key = os.urandom(32)
        self.dest.write_bytes(b'old')

    def save(self, level, age=0):
        self.metrics.write_text(f'lastvn_sample_timestamp_seconds {int(time.time())-age}\nlastvn_governor_level {level}\n')
        snapshot(self.db,self.key,self.dest,self.metrics)

    def test_defer_then_recover(self):
        for level,age in [(3,0),(4,0),(0,30),(1,-50),(9,0)]:
            self.assertRaises(Deferred,self.save,level,age)
            self.assertEqual(self.dest.read_bytes(),b'old')
        self.save(2)
        self.assertEqual(self.dest.stat().st_mode & 0o777,0o600)
        with closing(restore(self.dest.read_bytes(),self.key)) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM users').fetchone()[0],0)

    def test_mid_copy_and_verification(self):
        with patch('scheduled.check_pressure',side_effect=[None,Deferred()]):
            self.assertRaises(Deferred,self.save,0)
        with patch('scheduled.restore',side_effect=ValueError):
            self.assertRaises(ValueError,self.save,0)
        self.assertEqual(self.dest.read_bytes(),b'old')
        self.assertEqual(list(self.dest.parent.glob('tmp*')),[])
