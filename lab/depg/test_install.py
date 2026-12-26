"""Exercise file replacement on temporary files only. No live systemd calls."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]/"database/vpn"))
import pg_rollout as p


class Install(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.enterContext(patch.multiple(p, STORE=root/"store", BACK=root/"backup"))
        p.STORE.write_bytes(p.ORIGINAL)
        for key in ("ready", "probe", "restart"):
            self.enterContext(patch.object(p, key))

    def test_roundtrip(self):
        p.change(False)
        self.assertEqual(p.STORE.read_bytes(), p.candidate())
        p.change(False)
        p.restart.assert_called_once()
        p.change(True)
        self.assertEqual(p.STORE.read_bytes(), p.ORIGINAL)

    def test_failed_checks(self):
        p.ready.side_effect = [None, RuntimeError("offline")]
        with self.assertRaisesRegex(RuntimeError, "offline"):
            p.change(False)
        self.assertEqual(p.STORE.read_bytes(), p.ORIGINAL)
        self.assertEqual(p.restart.call_count, 2)

    def test_failed_restart(self):
        p.restart.side_effect = [RuntimeError("failed"), None]
        with self.assertRaisesRegex(RuntimeError, "failed"):
            p.change(False)
        self.assertEqual(p.STORE.read_bytes(), p.ORIGINAL)

    def test_refuse_drift(self):
        p.STORE.write_bytes(b"custom")
        with self.assertRaisesRegex(RuntimeError, "UNKNOWN_STORE"):
            p.change(False)
        p.restart.assert_not_called()


if __name__ == "__main__":
    unittest.main()
