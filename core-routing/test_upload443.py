from unittest import TestCase
from upload443 import parse, rates


class Upload(TestCase):
    def test_directions(self):
        rows = """ESTAB 0 0 192.0.2.1:443 192.0.2.2:5555 sk:a bytes_received:100000000
ESTAB 0 0 [::1]:443 [::1]:4444 sk:b bytes_received:100000000
ESTAB 0 0 192.0.2.1:5555 192.0.2.2:443 sk:c bytes_sent:80000000 bytes_retrans:250000"""
        self.assertEqual(rates((0, {}, 0), (2, parse(rows), 100000000)),
                         (400, 400, 0, 0, 320, 1))

    def test_closed_and_reset(self):
        old = {(True, 'a'): (500, 0, 0), (False, 'b'): (0, 100, 0)}
        self.assertEqual(rates((0, old, None), (1, {(True,'a'): (1,0,0)}, None)),
                         (None, 0, 0, 0, 0, 0))
