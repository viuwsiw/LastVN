import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
import rotate_external as r


class Rotation(unittest.TestCase):
    def test_format(self):
        a = (
            r"vless\://00000000-0000-4000-8000-000000000001@87.242.103.201:8443?flow=xtls-rprx-vision&type=tcp&security=reality&fp=firefox&sni=yandex.ru&pbk="
            + "a" * 43
            + "&sid="
            + "0" * 16
        )
        b = (
            "trojan://"
            + "b" * 32
            + "@46.254.19.83:8443?type=tcp&security=tls&fp=firefox&sni=node4.colorglad.com&alpn=h2,http/1.1"
        )
        for i, v in enumerate((a, b)):
            self.assertTrue(
                r.profile(v + "#test", i).startswith(v.replace(chr(92), "") + "#")
            )
            for bad in (
                v + "&allowInsecure=1",
                v.replace("8443", "443"),
                v + "&fp=firefox",
                v.replace("tcp", "udp"),
            ):
                self.assertRaises(ValueError, r.profile, bad, i)

    def test_transaction(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch.multiple(r, TARGET=Path(d) / "file", BACKUPS=d),
            patch.object(r, "fetch") as fetch,
        ):
            r.TARGET.write_text("a\nb\n")
            fetch.side_effect = [None, ["a", "b"], ["c", "d"]]
            self.assertEqual(r.rotate(["c", "d"], ["1" * 32, "2" * 32]), 1)
            self.assertEqual(r.TARGET.stat().st_mode & 0o777, 0o600)
            fetch.side_effect = [["c", "d"], ["wrong"]]
            self.assertRaises(RuntimeError, r.rotate, ["e", "f"], ["2" * 32])
            self.assertEqual(r.TARGET.read_text(), "c\nd\n")
            fetch.side_effect = [None]
            self.assertRaises(ValueError, r.rotate, ["x", "y"], ["1" * 32])
