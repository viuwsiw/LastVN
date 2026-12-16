from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
import tempfile
import dedicated_web as w


class Dedicated(TestCase):
    def test_scoped(self):
        base=w.front.domain.front((w.HERE/'front.cfg').read_text())
        for cfg in (base,w.front.render(base,w.front.LUA)):
            output=w.render(cfg)
            self.assertEqual(''.join(line for line in output.splitlines(True) if w.WEB not in line),cfg)
            self.assertLess(output.index('use_backend lastvn_ru if { dst'),output.index('use_backend portal'))
        self.assertRaises(ValueError,w.render,base+'custom')

    def test_rollback(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            f=root/'cfg'
            base=w.front.domain.front((w.HERE/'front.cfg').read_text())
            f.write_text(base)
            stat=Path.stat
            def owned(p,*args,**kwargs):
                info=stat(p,*args,**kwargs)
                if p.parent==root:
                    values=list(info)
                    values[4]=0
                    return type(info)(values)
                return info
            with (patch.object(Path,'stat',owned),patch.object(w,'BACKUP',root/'backup'),
                  patch.object(w.front.domain,'FRONT',f),patch.object(w,'preflight') as check,
                  patch.object(w.front,'restart') as restart,patch.object(w.front,'validate'),
                  patch.object(w.front,'verify')):
                check.side_effect=[None,RuntimeError('test')]
                self.assertRaises(RuntimeError,w.install,'apply')
                self.assertEqual(f.read_text(),base)
                check.side_effect=None
                w.install('apply')
                w.install('apply')
                self.assertEqual(restart.call_count,3)
                w.install('rollback')
                self.assertEqual(f.read_text(),base)
