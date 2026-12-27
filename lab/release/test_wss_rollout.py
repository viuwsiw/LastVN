"""Exercise the local transaction and independent systemd recovery on disposable CI."""
import os
from pathlib import Path
import secrets
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'core-routing'))
import wss_rollout as r


class Recovery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(patch.object(r, 'STATE', Path(tmp.name)/'state'))
        self.restore = self.enterContext(patch.object(r.profile, 'restore'))
        self.apply = self.enterContext(patch.object(r.profile, 'apply'))
        self.plan = dict(de=False)

    def test_partial_and_manual(self):
        with patch.object(r, 'arm'), patch.object(r, 'disarm'):
            with self.assertRaisesRegex(RuntimeError, 'interrupt'):
                with r.transaction(False, self.plan) as token:
                    r.advance(False, token)
                    raise RuntimeError('interrupt')
            self.restore.assert_called_once_with(self.plan)
            self.assertEqual(r.load(False)['status'], 'restored')
            with r.transaction(False, self.plan) as token:
                r.advance(False, token)
                r.advance(False, token, commit=True)
            self.assertEqual(r.load(False)['status'], 'active')
            r.restore(False, 'deadbeefdeadbeef')
            self.assertEqual(self.restore.call_count, 1)
            r.restore(False)
            r.restore(False)
            self.assertEqual(self.restore.call_count, 2)

    def test_guard_after_reboot(self):
        with patch.object(r, 'arm'), patch.object(r, 'disarm'):
            token = secrets.token_hex(8)
            r.begin(False, self.plan, token)
            r.advance(False, token)
            with patch.object(r, 'boot', return_value='another-boot'):
                r.guard(False, token)
            self.restore.assert_called_once_with(self.plan)
            with self.assertRaisesRegex(RuntimeError, 'TRIAL_EXPIRED'):
                r.advance(False, token, commit=True)

    def test_systemd_orphan(self):
        # Use the actual snapshot, UID, enabled unit and watch loop. Only the
        # operation being restored is replaced by a disposable marker.
        token = secrets.token_hex(8)
        path = r.unit_path(token)
        def snapshot(t):
            script = real_snapshot(t)
            entry = script.with_name('orphan_test.py')
            entry.write_text(f"""import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import wss_rollout as r
r.STATE = Path({str(r.STATE)!r})
r.profile.restore = lambda plan: (r.STATE/'recovered').touch()
r.main(sys.argv[1:])
""")
            return entry
        real_snapshot = r.snapshot
        try:
            with patch.object(r, 'snapshot', snapshot), patch.object(r, 'DEADLINE', 24):
                pid = os.fork()
                if not pid:
                    try:
                        r.begin(False, self.plan, token)
                        r.advance(False, token)
                        os._exit(0)  # No context-manager cleanup.
                    except BaseException:
                        import traceback
                        traceback.print_exc()
                        os._exit(1)
                self.assertEqual(os.waitpid(pid, 0)[1], 0)
            self.assertEqual(r.load(False)['status'], 'pending')
            for _ in range(80):
                if not path.exists():
                    break
                time.sleep(.5)
            self.assertTrue((r.STATE/'recovered').exists())
            self.assertEqual(r.load(False)['status'], 'restored')
            self.assertFalse(path.exists())
            print('SYSTEMD_ORPHAN_RECOVERY_OK')
        finally:
            r.disarm(False, token)


if __name__ == '__main__':
    os.umask(0o077)
    unittest.main()
