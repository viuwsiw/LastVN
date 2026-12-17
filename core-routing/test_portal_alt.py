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

    def test_exact_website_upgrade(self):
        c = fixture()
        r.configure(c)
        old = json.dumps(c).encode()
        dual = a.candidate(Path("main"), old)
        self.assertEqual(a.website(Path("main"), old), a.website(Path("main"), dual))
        rules = json.loads(a.website(Path("main"), dual))["routing"]["rules"]
        self.assertEqual(rules[0], fixture()["routing"]["rules"][0])
        self.assertEqual(rules[1:3], r.WEB_RULES)
        self.assertEqual(rules[3:5], r.WEB_IP_RULES)
        self.assertEqual(rules[5]["outboundTag"], "block")
        self.assertEqual(rules[6], r.WEB_DIRECT)
        self.assertEqual(rules[7]["outboundTag"], "ru-v4")
        self.assertEqual(r.WEB_NAMES, ["full:lastvn.ru", "full:www.lastvn.ru"])
        c["routing"]["rules"].append(
            dict(domain=["full:www.lastvn.ru"], outboundTag="block")
        )
        self.assertRaises(ValueError, a.website, Path("main"), json.dumps(c).encode())

    def test_web_generator(self):
        gen = b'a=("direct", "ru-v4", "block", "lastvn-portal-tls")\n' * 2
        updated = a.website(r.GEN, gen)
        self.assertEqual(updated.count(r.ALT_TAG.encode()), 2)
        self.assertEqual(a.website(r.GEN, updated), updated)

    def test_explicit_activation(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "cfg"
            f.write_bytes(b"fixture")
            with (
                patch.object(a, "WEB_BACKUP", Path(d)),
                patch.object(r, "FILES", (f,)),
                patch.object(a, "stage") as stage,
                patch.object(a, "validate"),
                patch.object(r.de, "ready", return_value=False) as ready,
                patch.object(r.de, "restart") as restart,
                patch.object(r, "probe") as probe,
            ):
                self.assertRaises(RuntimeError, a.activate)
                restart.assert_not_called()
                ready.return_value = True
                probe.side_effect = [None, RuntimeError("failed")]
                self.assertRaises(RuntimeError, a.activate)
                self.assertEqual(stage.call_args.args[0], "rollback")
                self.assertEqual(restart.call_count, 2)
                probe.side_effect = None
                a.activate()
                self.assertEqual(restart.call_count, 3)

    def test_upgrade_domain_only(self):
        path = Path("main")
        cfg = fixture()
        cfg["dns"] = {"hosts":{"unrelated.test":"192.0.2.1"},"queryStrategy":"UseIP"}
        old = a.domain_website(path,json.dumps(cfg).encode())
        new = a.website(path,old)
        self.assertEqual(new,a.website(path,new))
        updated = json.loads(new)
        self.assertEqual(updated["dns"]["hosts"], {
            "unrelated.test":"192.0.2.1","lastvn.ru":r.WEB_IPV4,"www.lastvn.ru":r.WEB_IPV4})
        self.assertEqual(updated["dns"]["queryStrategy"],"UseIP")
        self.assertEqual(updated["outbounds"],json.loads(old)["outbounds"])
        updated["dns"]["hosts"]["lastvn.ru"]="192.0.2.2"
        self.assertRaises(ValueError,a.website,path,json.dumps(updated).encode())

    def test_apply_clean_and_repeat(self):
        c = fixture()
        c['inbounds']=[]
        path = Path("main")
        result = a.website(path, json.dumps(c).encode())
        self.assertEqual(a.website(path,result),result)
        cfg=json.loads(result)
        self.assertEqual(cfg['routing']['rules'][1:3],r.WEB_RULES)
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'main'
            f.write_bytes(result)
            with (patch.object(r,'FILES',(f,)), patch.object(a,'WEB_BACKUP',Path(d)/'backup'),
                  patch.object(r,'probe') as probe, patch.object(a,'activate') as activate):
                a.apply_web()
                activate.assert_not_called()
                self.assertEqual(probe.call_count,2)
                cfg['inbounds']=[dict(protocol='vless')]
                f.write_text(json.dumps(cfg))
                self.assertRaises(ValueError,a.apply_web)
                activate.assert_not_called()

    def test_rebase_preserves_live_accounts_and_strict_rollback(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            f = root / 'main'
            backup = root / 'backup'
            backup.mkdir(mode=0o700)
            c = fixture()
            c['inbounds'] = []
            initial = json.dumps(c).encode()
            (backup / f.name).write_bytes(initial)
            c['routing']['rules'][0]['user'].append('added')
            live = json.dumps(c).encode()
            f.write_bytes(live)
            stat = Path.stat

            def owned(p, *args, **kwargs):
                info = stat(p, *args, **kwargs)
                if p in (f, backup):
                    values = list(info)
                    values[4] = 0
                    return os.stat_result(values)
                return info

            with (
                patch.object(Path,'stat',owned),
                patch.object(a,'WEB_BACKUP',backup),
                patch.object(r,'FILES',(f,)),
                patch.object(r,'write',side_effect=Path.write_bytes),
                patch.object(r.de,'ready',return_value=True),
                patch.object(r.de,'restart') as restart,
                patch.object(a,'validate'),
                patch.object(r,'probe') as probe,
            ):
                options = dict(backup=backup,transform=a.website)
                self.assertRaises(ValueError,a.stage,'rollback',**options)
                self.assertRaises(RuntimeError,a.stage,'stage',expected={f:initial},**options)
                probe.side_effect = RuntimeError('probe failed')
                self.assertRaises(RuntimeError,a.apply_web)
                self.assertEqual((backup/f.name).read_bytes(),initial)
                probe.side_effect = None
                a.apply_web()
                self.assertEqual((next(root.glob('backup.previous.*'))/f.name).read_bytes(),initial)
                self.assertEqual((backup/f.name).read_bytes(),live)
                self.assertEqual(f.read_bytes(),a.website(f,live))
                a.apply_web()
                restart.assert_called_once()
                a.stage('rollback',**options)
                self.assertEqual(f.read_bytes(),live)
