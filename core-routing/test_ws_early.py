import unittest
from ws_early import early_data


class Profiles(unittest.TestCase):
    def test_isolation(self):
        def profile(name, port, path='/ws', security='tls'):
            return dict(remarks='LastVN | 🇩🇪 '+name, outbounds=[dict(protocol='vless',
                        settings=dict(port=port), streamSettings=dict(network='ws',
                        security=security, wsSettings=dict(path=path)))])
        first = 'WebSocket 1 ⚡⚡'
        second = 'WebSocket 2 ⚡⚡ (AdBlock YT)'
        docs = [profile(first,19450), profile(second,443), profile(second,19443),
                profile(first,443), profile(second,443,'/ws?x=1'), profile(first,19450,security='none'),
                dict(remarks='🇩🇪 LastVN | Stable',outbounds=[{},{}]), dict(type='amneziawg')]
        trial = early_data(docs)
        self.assertEqual(trial[:3],[profile(first,19450,'/ws?ed=2048'),
                         profile(second,443,'/ws?ed=2048'),profile(second,19443,'/ws?ed=2048')])
        self.assertEqual(docs[0],profile(first,19450))
        self.assertEqual(trial[3:],docs[3:])
        self.assertEqual(early_data(trial),trial)

class Rollout(unittest.TestCase):
    def test_roundtrip(self):
        import ws_rollout as ws
        src = ws.MARK + b'\n    def feed(self):\n        if True:\n            if True:\n' + ws.OLD
        installed = ws.patch(src,False)
        self.assertEqual(ws.patch(installed,False),installed)
        self.assertEqual(ws.patch(installed,True),src)
        self.assertRaises(RuntimeError,ws.patch,src.replace(b'APPROVED',b'OTHER'),False)

    def test_failed_restart_restores_generator(self):
        import ws_rollout as ws
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            sub = root/'handler'
            src = (b"STABLE_APPROVED = ['"+b'a'*64+b"']\n"+ws.MARK+
                   b'\n    def feed(self):\n        if True:\n            if True:\n'+ws.OLD)
            sub.write_bytes(src)
            api = dict(SUB=sub,prepare=lambda:({'a'*64},{'test':None}))
            with patch.object(ws.stable,'verify'),patch.object(ws,'preflight'), \
                 patch.object(ws.profile_names,'write',side_effect=lambda before,data:sub.write_bytes(data)), \
                 patch.object(ws.profile_names,'restart',side_effect=[RuntimeError('failed'),None]):
                self.assertRaisesRegex(RuntimeError,'failed',ws.deploy,'apply',api,root)
                self.assertEqual(sub.read_bytes(),src)
