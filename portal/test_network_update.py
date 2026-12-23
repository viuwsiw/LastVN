"""Release safety with disposable files only."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import network_update as release


class Update(unittest.TestCase):
    def setUp(self):
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.folder=root/'backup'
        self.folder.mkdir()
        self.site=root/'site.conf'
        self.site.write_bytes(b'server_name lastvn.ru;\n    location = /account/ {\n/run/lastvn-portal/http.sock')
        self.enterContext(patch.object(release,'APP',root))
        self.enterContext(patch.object(release,'SITES',[self.site]))
        self.enterContext(patch.object(release,'activate'))
        self.smoke=self.enterContext(patch.object(release,'smoke'))
        self.app=root/'portal.py'
        self.app.write_bytes(b'# PG adapter\ndef run(db, *args): pass\n')
        self.enterContext(patch.object(release,'OLD',{'portal.py':release.digest(self.app.read_bytes().split(b'\n',1)[1])}))

    def test_release(self):
        original=self.app.read_bytes()
        release.deploy(release.plan(),self.folder)
        self.assertTrue(self.app.read_bytes().startswith(b'# PG adapter'))
        self.assertEqual(release.plan(),{})
        current=self.site.read_bytes()
        self.site.write_bytes(b'changed')
        with self.assertRaises(ValueError):
            release.restore(self.folder)
        self.site.write_bytes(current)
        release.restore(self.folder)
        self.assertEqual(self.app.read_bytes(),original)

    def test_failure(self):
        original=self.app.read_bytes()
        self.smoke.side_effect=RuntimeError()
        with self.assertRaises(RuntimeError):
            release.deploy(release.plan(),self.folder)
        self.assertEqual(self.app.read_bytes(),original)
        self.assertFalse((release.APP/'network_quality.py').exists())
        self.app.write_bytes(original+b'# custom')
        with self.assertRaises(ValueError):
            release.plan()
