"""Static page update must leave the previous version intact on any failed check."""
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest
from unittest.mock import patch

import entry_fix
import webfix


class StaticUpdate(unittest.TestCase):
    def test_existing_install(self):
        subprocess.run([sys.executable, "-IB", str(Path(__file__).with_name("build.py"))], check=True)
        new = Path(__file__).with_name("index.html").read_bytes()
        self.assertEqual(webfix.digest(new), entry_fix.NEW)
        with tempfile.TemporaryDirectory() as d:
            old = b"fixture"
            page = Path(d) / "index.html"
            backup = Path(d) / "old"
            page.write_bytes(old)
            with patch.multiple(webfix, PAGE=page, BACKUP=backup, BASES={webfix.digest(old)}), \
                 patch.object(webfix, "verify", entry_fix.verify), \
                 patch.object(entry_fix, "verify_port") as probe:
                probe.side_effect = [None, None, None, RuntimeError("19443")]
                self.assertRaises(RuntimeError, webfix.install, False)
                self.assertEqual(page.read_bytes(), old)
                self.assertEqual(backup.read_bytes(), old)
                self.assertEqual([x.args[1] for x in probe.call_args_list], [443,19443]*2)
                probe.side_effect = None
                webfix.install(False)
                webfix.install(False)
                self.assertEqual(page.read_bytes(), new)
                webfix.install(True)
                self.assertEqual(page.read_bytes(), old)
                page.write_bytes(b"newer release")
                self.assertRaises(RuntimeError, webfix.install, False)
                self.assertEqual(page.read_bytes(), b"newer release")
