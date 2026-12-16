import json
import os
from pathlib import Path
import tempfile
from unittest import TestCase
from unittest.mock import patch
import portal_alt as a
import portal_route as r
from test_portal_route import fixture


class TestPortalAlt(TestCase):
    def test_scope(self):
        c = fixture()
        r.configure(c)
        updated = json.loads(a.candidate(Path("main"), json.dumps(c).encode()))
        self.assertEqual(
            updated["routing"]["rules"].pop(2),
            dict(r.RULE, port="19443", outboundTag=r.ALT_TAG),
        )
        self.assertEqual(updated["outbounds"].pop(), r.ALT_OUT)
        self.assertEqual(updated, c)
        c["routing"]["rules"].reverse()
        self.assertRaises(ValueError, a.candidate, Path("main"), json.dumps(c).encode())
        self.assertRaises(ValueError, a.candidate, r.GEN, b"unknown")

    def test_staging(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            paths = (root / "main", root / "gw", root / "gen")
            c = fixture()
            r.configure(c)
            for path in paths[:2]:
                path.write_text(json.dumps(c))
            src = Path(__file__).with_name("apply.py").read_text()
            paths[2].write_bytes(
                r.generator(
                    (
                        "if True:\n"
                        + src.split('"""    if any(')[1]
                        .split("\n", 1)[1]
                        .split('""" + anchor')[0]
                    ).encode()
                )
            )
            before = [p.read_bytes() for p in paths]
            stat = Path.stat

            def owned(p, *args, **kwargs):
                info = stat(p, *args, **kwargs)
                if p.parent == root:
                    values = list(info)
                    values[4] = 0
                    return os.stat_result(values)
                return info

            def write(p, b):
                if p == paths[1]:
                    raise OSError
                p.write_bytes(b)

            with (
                patch.object(Path, "stat", owned),
                patch.object(a, "BACK", root / "back"),
                patch.multiple(r, FILES=paths, GEN=paths[2]),
                patch.object(a, "validate"),
                patch.object(r, "probe") as probe,
                patch.object(r.de, "restart") as restart,
                patch.object(r, "write", side_effect=write) as writer,
            ):
                a.stage("check")
                self.assertEqual(probe.call_count, 2)
                writer.assert_not_called()
                self.assertRaises(OSError, a.stage, "stage")
                self.assertEqual(before, [p.read_bytes() for p in paths])
                writer.side_effect = Path.write_bytes
                a.stage("stage")
                a.stage("stage")
                self.assertTrue(all(r.ALT_TAG in p.read_text() for p in paths))
                after = paths[0].read_bytes()
                paths[0].write_bytes(b"changed")
                self.assertRaises(ValueError, a.stage, "rollback")
                paths[0].write_bytes(after)
                a.stage("rollback")
                self.assertEqual(before, [p.read_bytes() for p in paths])
                restart.assert_not_called()
