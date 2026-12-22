from unittest import TestCase
from collections import Counter, defaultdict
from unittest.mock import patch
import struct
import socket
import tcp_watch as t


class Watch(TestCase):
    def test_diag(self):
        for length in (232,248):
            msg = bytearray(76+length)
            msg[0] = socket.AF_INET6
            struct.pack_into('!HH',msg,4,40000,11086)
            msg[24:40] = t.ip_address('fd42:4c56:72::1').packed
            struct.pack_into('=HH',msg,72,length+4,2)
            struct.pack_into('=I',msg,176,7)
            if length==248:
                struct.pack_into('=H',msg,316,3)
            self.assertEqual(t.decode(bytes(msg))[1],('RU-link',3 if length==248 else None,7))

    def test_multiple(self):
        counts = defaultdict(Counter)
        previous = {1:('local',20,90)}
        current = {1:('local',23,99),2:('local',1,5)}
        t.accumulate(previous,current,counts)
        t.accumulate(current,current,counts)
        self.assertEqual(counts['local'],{1:3,2:1})

    @patch('subprocess.check_output',return_value='ESTAB 0 0 [::1]:55333 [::ffff:192.0.2.1]:443 sk:ace retrans:0/8')
    def test_ss(self,run):
        self.assertEqual(t.ss_snapshot(),{'ace':('out443-v4',None,8)})
