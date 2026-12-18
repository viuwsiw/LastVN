import unittest
from xray_errors import summary


class XrayErrors(unittest.TestCase):
    def test_only_bounded_labels(self):
        observed = summary([
            '[Warning] user-private: REALITY: invalid connection',
            'read tcp 192.0.2.1:123: i/o timeout',
            '[Error] write: broken pipe',
            'TLS handshake timeout',
            '[Warning] WebSocket is deprecated',
            'private path: websocket: bad handshake',
            'connection accepted',
        ])
        self.assertEqual(observed, {'timeout': 2, 'reset': 1, 'reality_reject': 1,
                                    'deprecated': 1, 'ws_upgrade': 1})
