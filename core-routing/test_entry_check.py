import io
import unittest
from unittest.mock import patch
from subprocess import CompletedProcess
import entry_check as e


class Entry(unittest.TestCase):
    def test_counts(self):
        tcp = """ESTAB 0 0 [::]:443 [::1]:52123 sk:123
ESTAB 0 0 127.0.0.1:52001 127.0.0.1:29444 users:(("haproxy",pid=12)) sk:aa
ESTAB 0 0 127.0.0.1:52002 127.0.0.1:29444 users:(("xray",pid=10)) sk:ab
LISTEN 0 0 *:443 *:* sk:1
ESTAB 0 0 127.0.0.1:29444 127.0.0.1:52001 sk:2"""
        unix = 'u_str ESTAB 0 0 /run/lastvn-portal/http.sock 1234 * 567'
        self.assertEqual(e.sockets(tcp,unix),{'123':'443','aa':'haproxy','ab':'xray','unix-1234':'api'})

    def test_errors(self):
        results = [CompletedProcess([],rc,b) for rc,b in
                   [(28,b'000'),(22,b'502'),(0,b'<html>secret200'),(0,b'{"error":"secret"}200')]]
        with patch.object(e.sp,'run',side_effect=results),patch('sys.stdout',new_callable=io.StringIO) as log:
            self.assertEqual(e.direct(19443,19443),['page=curl28','status=HTTP502','me=INVALID','auth_key=INVALID'])
            self.assertNotIn('secret',log.getvalue())

    def test_read_only(self):
        with patch.object(e.route.de,'UNITS',{}),patch.object(e.route,'install') as install:
            e.route.audit(inspect_only=True)
            install.assert_not_called()
