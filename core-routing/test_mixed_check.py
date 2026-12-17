import unittest
from unittest.mock import patch
import mixed_check as check
import portal_route as route


class MixedCheck(unittest.TestCase):
    def test_order_and_families(self):
        rules = [*route.WEB_RULES, route.WEB_DIRECT,
                 dict(outboundTag='ru-v4',domain=['domain:ru','domain:xn--p1ai'])]
        config = dict(routing=dict(rules=rules),outbounds=[
            dict(tag='direct',streamSettings=dict(sockopt=dict(happyEyeballs=check.RACE)))])
        self.assertTrue(all(check.route_summary(config).values()))
        rules.reverse()
        self.assertFalse(check.route_summary(config)['web_before_ru'])

    def test_softnet_is_hex_per_cpu(self):
        with patch.object(check.Path,'read_text',return_value='10 0a 02 00\n20 10 ff 00\n'):
            self.assertEqual(check.linux_stats(None),dict(softnet_drop=26,softnet_squeeze=257))
