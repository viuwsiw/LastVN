import unittest
from ws_candidate import early_data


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
