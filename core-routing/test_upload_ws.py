from unittest import TestCase
from unittest.mock import Mock
from upload_ws import parse, ports, rates


class WebSocket(TestCase):
    def test_profile(self):
        profile = Mock()
        profile.read_text.return_value = 'host\t19451\tid\tpath'
        self.assertEqual(ports(profile)[0], 19451)
        profile.exists.return_value = False
        self.assertEqual(ports(profile)[0], 19450)

    def test_proxy_legs_not_added(self):
        listeners = (19450, 19449)
        rows = """ESTAB 0 0 [::1]:19449 [::1]:5000 sk:b bytes_received:50000000
ESTAB 0 0 [::1]:5000 [::1]:19449 sk:c bytes_sent:50000000
ESTAB 0 0 192.0.2.1:19450 192.0.2.2:5555 sk:a bytes_received:51000000 bytes_sent:25000000"""
        old = (0, {(19450, 'a'): (1000000,0,0)})
        self.assertEqual(rates(old,(1,parse(rows,listeners)),listeners),
                         {19450:(400,200,0),19449:(400,0,0)})
