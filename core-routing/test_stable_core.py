import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import stable_core as s


class Stable(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.target = root/'xray'
        self.target.write_bytes(b'old')
        self.target.chmod(0o755)
        new = root/'new'
        new.write_bytes(b'new')
        for key,value in dict(TARGETS=[self.target],BACK=root/'backup').items():
            self.enterContext(patch.object(s,key,value))
        self.version = self.enterContext(patch.object(s,'version',return_value=(26,10,31)))
        self.fetch = self.enterContext(patch.object(s,'fetch',return_value=new))
        self.enterContext(patch.object(s,'services',return_value=['xray.service']))
        self.restart = self.enterContext(patch.object(s,'restart'))

    def test_skip(self):
        for v in [(26,11,9),(27,1,1)]:
            self.version.return_value = v
            s.update()
        self.fetch.assert_not_called()
        self.restart.assert_not_called()

    def test_restore(self):
        s.update()
        self.assertEqual(self.target.read_bytes(),b'new')
        s.restore()
        self.assertEqual(self.target.read_bytes(),b'old')
        self.assertEqual(self.target.stat().st_mode & 0o777,0o755)

    def test_failure(self):
        self.restart.side_effect = [RuntimeError,None]
        with self.assertRaises(RuntimeError):
            s.update()
        self.assertEqual(self.target.read_bytes(),b'old')
        self.assertEqual(self.restart.call_count,2)

    def test_newer_install(self):
        s.update()
        self.target.write_bytes(b'other')
        with self.assertRaises(ValueError):
            s.restore()
        self.assertEqual(self.target.read_bytes(),b'other')
