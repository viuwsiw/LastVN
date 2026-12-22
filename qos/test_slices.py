from pathlib import Path
import tempfile
import unittest
from slices import stage, NODES


class Slices(unittest.TestCase):
    def test_isolation(self):
        with tempfile.TemporaryDirectory() as d:
            for role in NODES:
                root = Path(d) / role
                stage(role, root)
                self.assertRaises(FileExistsError, stage, role, root)
                for dropin in root.glob("*.service.d/*.conf"):
                    name = dropin.read_text().split("Slice=")[1].strip()
                    self.assertTrue((root / name).is_file())
                    self.assertTrue(name.startswith("system-lastvn-"))
                self.assertIn(
                    "CPUWeight=10000", (root / "system-lastvn-vpn.slice").read_text()
                )
                self.assertEqual(
                    (root / "system-lastvn-backup.slice").exists(), role == "DE"
                )
                if role == "RU":
                    self.assertEqual(len(list(root.glob("*.slice"))), 1)
