import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from . import publish


class Resume(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base=Path(tmp.name)
        backup=base/'backup'
        backup.mkdir()
        self.old=base/'shop.html'
        self.new=base/'member.py'
        self.files={self.old:b'new page',self.new:b'new module'}
        self.old.write_bytes(b'old page')
        (backup/'0').write_bytes(b'old page')
        (backup/'shop.dump').write_bytes(b'dump')
        (backup/'files.json').write_text(json.dumps({str(self.old):'0',str(self.new):None}))
        for key,value in [('BACK',backup),('refresh',lambda live:None)]:
            ctx=patch.object(publish,key,value)
            ctx.start()
            self.addCleanup(ctx.stop)

    def test_resume(self):
        with patch.object(publish,'initialize') as init, patch.object(publish,'check_edge',side_effect=[ValueError(),None]) as edge, patch('time.sleep'):
            publish.apply(self.files)
            init.assert_not_called()
            self.assertEqual(edge.call_count,2)
            self.assertEqual(self.old.read_bytes(),b'new page')
            self.assertEqual((publish.BACK/'0').read_bytes(),b'old page')

    def test_rollback(self):
        with patch.object(publish,'check_edge',side_effect=ValueError()),patch('time.sleep'):
            with self.assertRaises(ValueError):
                publish.apply(self.files)
        publish.restored(self.files)
        self.assertFalse(self.new.exists())

    def test_changed_files(self):
        self.old.write_bytes(b'changed')
        with self.assertRaises(SystemExit):
            publish.apply(self.files)
        self.assertEqual(self.old.read_bytes(),b'changed')
