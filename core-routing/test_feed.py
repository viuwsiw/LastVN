import socket
import struct
from collections import defaultdict, Counter
from unittest import TestCase
from tcp_watch import decode
from feed_check import update


class Feed(TestCase):
    def test_details(self):
        msg = bytearray(76+248)
        msg[0] = socket.AF_INET
        msg[1] = 1
        struct.pack_into('!HH',msg,4,50000,443)
        struct.pack_into('=IHH',msg,68,99,252,2)
        struct.pack_into('=QQ',msg,276,15000,5000)
        struct.pack_into('=H',msg,316,5)
        cookie,row = decode(bytes(msg),True)
        self.assertEqual(row,('out443-v4',99,1,5,0,15000,5000))
        data = defaultdict(Counter)
        labels = {}
        old = {cookie:('out443-v4',99,1,4,0,10000,3000)}
        update(old,{cookie:row},{99:'xray'},labels,data)
        update({cookie:row},{cookie:row},{},labels,data)
        self.assertEqual(data['xray/out443-v4'],Counter(timeouts=1,sent=5000,repeat=2000,retrans=0))

    def test_ports(self):
        from tcp_watch import group
        from ipaddress import ip_address
        for port in (2443,19443,19450,443):
            self.assertEqual(group(ip_address('192.0.2.1'),port,48400),f'in{port}-v4')

    def test_read(self):
        from compare_feed import size_info
        src = 'class Meter:\n    async def download(self, reader):\n        chunk = await reader.read(1024 * 64)'
        self.assertEqual(size_info(src),('BinOp',[64,1024]))
