from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import Mock, patch
import lastos


class Hardware(unittest.TestCase):
    def setUp(self):
        self.ui=lastos.LastOS(Mock())
        self.ui.screen.getmaxyx.return_value=(18,44)
        self.ui.panel='hardware'

    def test_cpu(self):
        with patch.object(lastos,'read_system_file',side_effect=[
                'cpu0 0 0 0 0 0 0 0 0','cpu0 20 0 20 40 0 0 10 10']):
            self.ui.sample_cores()
            self.ui.sample_cores()
        self.assertEqual(self.ui.core_lines[0].split(),['cpu0','50.0%','10.0%','10.0%'])

    def test_cancel(self):
        self.ui.sample_cores()
        self.ui.screen.getch.return_value=ord('n')
        with patch.object(lastos.os,'geteuid',return_value=0),patch.object(lastos,'command') as cmd:
            self.ui.hardware_key(ord('g'))
            cmd.assert_not_called()

    def test_actions(self):
        self.ui.sample_cores()
        self.ui.screen.getch.return_value=ord('y')
        self.ui.show_output=Mock()
        with patch.object(lastos.os,'geteuid',return_value=0),patch.object(lastos,'command',return_value=(0,'ok')) as cmd:
            for k,action in [('g','game'),('b','rollback'),('i','status')]:
                self.ui.hardware_key(ord(k))
                self.assertEqual(cmd.call_args.args[-1],action)

    def test_install(self):
        m=runpy.run_path('lastos-hardware-update.py')
        self.assertRaises(ValueError,m['patch'],'other')
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)
            binary=folder/'lastos'
            binary.write_text('class LastOS:\n    def restart_service(self):\n        self.memory = memory_usage()\n        self.put(6, 2, "D Сервисы   U Пользователи   S Безопасность")\n        while True:\n            if self.panel != "services":\n                pass\n')
            before=binary.read_bytes()
            fake=Mock(wraps=binary)
            fake.stat.return_value=Mock(st_uid=0,st_mode=0o755)
            fake.parent=folder
            fake.__str__=Mock(return_value=str(binary))
            fake.__fspath__=Mock(return_value=str(binary))
            helper=Path('qos/rps_trial.py').read_bytes()
            with patch.dict(m['install'].__globals__,BIN=fake,HOME=folder),patch('subprocess.check_output',return_value=helper):
                m['install']('apply')
                self.assertIn('def draw_hardware(',binary.read_text())
                m['install']('rollback')
                self.assertEqual(binary.read_bytes(),before)
