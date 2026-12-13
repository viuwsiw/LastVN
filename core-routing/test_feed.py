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
