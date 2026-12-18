import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import bot_menus_update as u


class Release(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.old = {name:b'v=1' for name in u.OLD}
        self.new = {name:b'v=2' for name in u.NEW}
        self.enterContext(patch.multiple(u,APP=root,SAVE=root/'save',
            OLD={k:u.digest(v) for k,v in self.old.items()},
            NEW={k:u.digest(v) for k,v in self.new.items()}))
        for name,data in self.old.items():
            (root/name).write_bytes(data)
        self.enterContext(patch.object(u,'fetch',return_value=self.new))
        self.enterContext(patch.object(u,'verify'))
        self.restart = self.enterContext(patch.object(u,'restart'))

    def test_roundtrip(self):
        u.update('apply')
        self.assertEqual(u.read(u.APP),self.new)
        self.assertEqual(u.read(u.SAVE),self.old)
        self.assertTrue((u.SAVE/'update.py').exists())
        u.update('apply')
        self.restart.assert_called_once()
        u.update('rollback')
        self.assertEqual(u.read(u.APP),self.old)

    def test_health_failure(self):
        self.restart.side_effect = [ValueError('bad health'),None]
        self.assertRaises(ValueError,u.update,'apply')
        self.assertEqual(self.restart.call_count,2)
        self.assertEqual(u.read(u.APP),self.old)

    def test_unknown_version(self):
        (u.APP/'manager.py').write_bytes(b'local')
        self.assertRaises(ValueError,u.update,'apply')
        self.restart.assert_not_called()

    def test_preserve_later_edits(self):
        u.update('apply')
        (u.APP/'visits.py').write_bytes(b'local')
        self.assertRaises(ValueError,u.update,'rollback')
        self.assertEqual((u.APP/'visits.py').read_bytes(),b'local')

    def test_bad_backup(self):
        u.update('apply')
        (u.SAVE/'visits.py').write_bytes(b'bad')
        self.assertRaises(ValueError,u.update,'rollback')
        self.assertEqual(u.read(u.APP),self.new)


class Host(unittest.TestCase):
    def setUp(self):
        self.unit = dict(ExecStart='/usr/bin/python3 -B /opt/lastvn-portal/portal.py',
                         ActiveState='active',MainPID='43')
        self.enterContext(patch.object(u,'unit_fields',return_value=self.unit))
        self.poll = self.enterContext(patch.object(u.sp,'run')).return_value
        self.poll.returncode,self.poll.stdout = 3,'inactive\n'
        self.enterContext(patch.object(Path,'read_bytes',return_value=b'python3\0/opt/lastvn-portal/portal.py\0'))
        self.file = self.enterContext(patch.object(Path,'is_file',return_value=True))
        self.enterContext(patch.object(Path,'stat')).return_value.st_size = 32

    def test_hidden_loadcredential(self):
        u.check_host('apply')

    def test_no_bot(self):
        self.file.return_value=False
        self.assertRaisesRegex(ValueError,'NO_RUNTIME',u.check_host,'apply')

    def test_other_poller(self):
        self.poll.returncode,self.poll.stdout=0,'active'
        self.assertRaisesRegex(ValueError,'SEPARATE',u.check_host,'apply')

    def test_public_only(self):
        self.unit['ExecStart']+=' --public-only'
        self.assertRaisesRegex(ValueError,'PUBLIC_ONLY',u.check_host,'apply')

    def test_recover_stopped(self):
        self.unit.update(MainPID='0',ActiveState='failed')
        self.assertRaisesRegex(ValueError,'INACTIVE',u.check_host,'apply')
        u.check_host('rollback')
