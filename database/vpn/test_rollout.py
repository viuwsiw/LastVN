import subprocess
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
import rollout as r


class Rollout(unittest.TestCase):
    def test_split(self):
        main = dict(inbounds=[dict(protocol="vless", tag="client"), dict(protocol="socks", tag="via")],
                    routing=dict(rules=[dict(inboundTag=["client"], outboundTag="lastos-limit-x")]))
        self.assertEqual(r.paths(main)["client_rules"], 1)
        self.assertEqual(r.paths(main)["possible_relay_rules"], 0)
        main["routing"]["rules"][0].pop("inboundTag")
        self.assertEqual(r.paths(main)["possible_relay_rules"], 1)
        egress = dict(outbounds=[dict(tag="ru-v4", protocol="socks")],
                      routing=dict(rules=[dict(outboundTag="ru-v4")]))
        self.assertEqual(r.paths(egress)["split_rules"], 1)
        self.assertEqual(r.paths(egress)["ru_socks"], 1)

    def test_upgrade(self):
        old = subprocess.check_output(["git", "show", "15b2463:lastos-limits.py"],
                                      cwd=r.patch.ROOT).decode()
        with tempfile.TemporaryDirectory() as tmp, patch.object(r, "BACK", Path(tmp)/"source"):
            for source in [old, r.patch.pg("lastos-limits", old)]:
                r.BACK.write_bytes(source.encode())
                after = r.target(source, "apply-fast")
                self.assertEqual(r.target(after, "rollback-fast"), source)
                with self.assertRaises(RuntimeError):
                    r.target(after+"# drift", "rollback-fast")
                with self.assertRaises(ValueError):
                    r.target(source.replace("self.used += n","self.used += 1"), "apply-fast")


if __name__ == "__main__":
    unittest.main()
