import os
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
import split_front as f


class Install(unittest.TestCase):
    def test_transaction(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            front = root/'front.cfg'
            original = f.domain.front((f.HERE/'front.cfg').read_text())
            front.write_text(original)
            uid = os.geteuid()
            stat = Path.stat

            def owned(path,*args,**kwargs):
                info = stat(path,*args,**kwargs)
                if path.parent == root and info.st_uid == uid:
                    values = list(info)
                    values[4] = 0
                    return os.stat_result(values)
                return info

            with patch.object(f.domain,'FRONT',front), patch.object(Path,'stat',owned), \
                 patch.multiple(f,LUA=root/'script.lua',BACKUP=root/'backup'), \
                 patch('test_split_front.test'),patch.object(f,'validate'), \
                 patch.object(f,'restart') as restart, patch.object(f,'verify') as verify:
                verify.side_effect = [None, RuntimeError('postcheck')]
                self.assertRaises(RuntimeError,f.install,False)
                self.assertEqual(front.read_text(),original)
                self.assertEqual(restart.call_count,2)
                verify.side_effect = None
                f.install(False)
                f.install(False)
                self.assertEqual(restart.call_count,3)
                f.install(True)
                self.assertEqual(front.read_text(),original)
                front.write_text(original+'# custom')
                self.assertRaises(ValueError,f.install,False)
                self.assertEqual(restart.call_count,4)
