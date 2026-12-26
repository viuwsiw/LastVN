import base64
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import quote,unquote
import profile_names as n


class Names(unittest.TestCase):
    def test_links(self):
        def link(port,kind,flag,label):
            security='tls' if kind=='ws' else 'reality'
            return f'vless://demo@host:{port}?type={kind}&security={security}&path=%2Fa%3Db#'+quote('LastVN | '+flag+' '+label)
        lines=[link(19450,'ws','🇷🇺','WebSocket ⚡'),link(443,'ws','🇩🇪','WebSocket ⚡'),
               link(443,'tcp','🇩🇪','TCP + Reality'),link(19450,'ws','🇩🇪','WebSocket ⚡'),
               link(443,'grpc','🇩🇪','gRPC'),link(443,'tcp','🏳️','RU обход 1')]
        data=base64.b64encode(('\r\n'.join(lines)+'\r\n').encode())
        transform=n._lastvn_names(lambda v:v)
        result=transform(data)
        self.assertEqual(transform(result),result)
        self.assertEqual(transform(b'{"remarks":"split"}'),b'{"remarks":"split"}')
        out=base64.b64decode(result).decode().splitlines()
        for i in [0,4,5]:
            self.assertEqual(out[i],lines[i])
        self.assertEqual([x.partition('#')[0] for x in lines],[x.partition('#')[0] for x in out])
        self.assertEqual([unquote(x.partition('#')[2]) for x in out[1:4]],
                         ['LastVN | 🇩🇪 WebSocket 2 ⚡⚡ (AdBlock YT)','LastVN | 🇩🇪 TCP + Reality ⚡','LastVN | 🇩🇪 WebSocket 1 ⚡⚡'])

    def test_existing_generator(self):
        current = (Path(__file__).resolve().parents[1] / 'lastos-subscriptions.py').read_bytes()
        old = current.replace(b' (AdBlock YT)', b'')
        self.assertNotEqual(old, current)
        self.assertEqual(n.rename_ws2(old), current)
        self.assertEqual(n.rename_ws2(current), current)
        self.assertRaises(RuntimeError, n.rename_ws2, b'unknown')

    def test_install(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            sub=root/'sub'
            data=b'\ndef branded_profile(data, split):\n    return data\n'
            sub.write_bytes(data)
            with patch.multiple(n,SUB=sub,BACK=root/'backup'),patch.object(n,'restart') as restart, \
                    patch.object(Path,'is_socket',return_value=True),patch.object(n.subprocess,'run'), \
                    patch.object(n.os,'chown'):
                n.deploy(False)
                self.assertEqual(sub.read_bytes(),n.patch(data))
                n.deploy(True)
                self.assertEqual(sub.read_bytes(),data)
                restart.side_effect=[RuntimeError('failed'),None]
                self.assertRaises(RuntimeError,n.deploy,False)
                self.assertEqual(sub.read_bytes(),data)
