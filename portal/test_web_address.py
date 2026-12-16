import unittest
from unittest.mock import patch
import web_address as w


class WebAddress(unittest.TestCase):
    def test_address_filter(self):
        def dev(flags, ips):
            return dict(flags=flags,addr_info=[dict(family="inet",scope="global",local=ip) for ip in ips])
        self.assertEqual(w.candidates([dev([],["8.8.8.8"]),dev(["UP"],[*w.VPN,"198.19.0.4","10.0.0.1","1.1.1.1"])]),["1.1.1.1"])

    @patch("web_address.subprocess.check_output")
    def test_tls_api(self, call):
        call.side_effect=[b"page200",b'{"auth":true}200',b'wrong200',b'page200',b'{"auth":false}200']
        w.verify("127.0.0.1",19443,b"page")
        self.assertIn("Origin: https://lastvn.ru:19443",call.call_args.args[0])
        self.assertNotIn("-k",call.call_args.args[0])
        for _ in range(2):
            self.assertRaises(ValueError,w.verify,"127.0.0.1",443,b"page")
