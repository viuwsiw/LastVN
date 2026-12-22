import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import upload


class Upgrade(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)
        self.target=root/'meter'
        self.back=root/'backup'
        self.original=(Path(__file__).resolve().parents[1]/'lastos-limits.py').read_bytes()
        self.target.write_bytes(self.original)
        self.target.chmod(0o750)
        self.enterContext(patch.multiple(upload,TARGET=self.target,BACK=self.back))
        self.enterContext(patch.object(upload,'ready',return_value=True))
        self.restart=self.enterContext(patch.object(upload,'restart'))

    def test_only_upload_changes(self):
        for size in (65536,131072):
            before=self.original.replace(b'reader.read(131072)',f'reader.read({size})'.encode())
            after=upload.patch(before)
            self.assertEqual(after.replace(b'reader.read(262144)',f'reader.read({size})'.encode()),before)
            self.assertEqual(upload.patch(after),after)

    def test_existing_limit_skips_restart(self):
        for size in ('262144','256 * 1024','262_144'):
            data=self.original.replace(b'reader.read(131072)',f'reader.read({size})'.encode())
            self.target.write_bytes(data)
            upload.apply()
            self.assertFalse(self.back.exists())
            self.assertEqual(self.target.read_bytes(),data)
        self.restart.assert_not_called()

    def test_legacy_expression_and_rollback(self):
        before=self.original.replace(b'reader.read(131072)',b'reader.read(n=128*1024)')
        self.target.write_bytes(before)
        upload.apply()
        self.assertIn(b'reader.read(n=262144)',self.target.read_bytes())
        upload.rollback()
        self.assertEqual(self.target.read_bytes(),before)

    def test_custom_preserved(self):
        for arg,reason in [('262144 if self.rate else 65536','CONDITIONAL'),
                           ('private_name','READ_SIZE=Name'),('524288','READ_SIZE=524288'),
                           ('65536) or await reader.read(131072','READ_COUNT=2')]:
            data=self.original.replace(b'reader.read(131072)',f'reader.read({arg})'.encode())
            self.target.write_bytes(data)
            with self.assertRaisesRegex(RuntimeError,reason) as caught:
                upload.apply()
            self.assertNotIn('private_name',str(caught.exception))
            self.assertEqual(self.target.read_bytes(),data)
            self.assertFalse(self.back.exists())
        self.restart.assert_not_called()

    def test_roundtrip(self):
        upload.apply()
        self.assertEqual(self.target.stat().st_mode & 0o777,0o750)
        self.assertEqual((self.back/'original').read_bytes(),self.original)
        self.assertEqual((self.back/'upload.py').read_bytes(),Path(upload.__file__).read_bytes())
        self.assertRaises(RuntimeError,upload.apply)
        upload.rollback()
        self.assertEqual(self.target.read_bytes(),self.original)
        self.assertFalse(self.back.exists())
        self.assertEqual(self.restart.call_count,2)

    def test_auto_restore(self):
        self.restart.side_effect=[RuntimeError('failed'),None]
        self.assertRaisesRegex(RuntimeError,'failed',upload.apply)
        self.assertEqual(self.target.read_bytes(),self.original)
        self.assertEqual(self.restart.call_count,2)

    def test_admin_change(self):
        upload.apply()
        self.target.write_bytes(b'changed')
        self.assertRaisesRegex(RuntimeError,'LATER_CHANGE',upload.rollback)
        self.assertEqual(self.target.read_bytes(),b'changed')
        self.assertTrue(self.back.exists())

    def test_unknown(self):
        self.target.write_bytes(b'custom')
        self.assertRaises(RuntimeError,upload.apply)
        self.restart.assert_not_called()
        self.assertFalse(self.back.exists())

    def test_retry_rollback(self):
        upload.apply()
        self.restart.side_effect=[RuntimeError('failed'),None]
        self.assertRaises(RuntimeError,upload.rollback)
        self.assertEqual(self.target.read_bytes(),self.original)
        upload.rollback()
        self.assertFalse(self.back.exists())
