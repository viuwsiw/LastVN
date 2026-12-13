import base64
import json
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import auth_box
import os


def encoded(b):
    return base64.urlsafe_b64encode(b).rstrip(b'=').decode()


def message(ticket):
    pub=serialization.load_der_public_key(base64.b64decode(ticket['public']))
    key=os.urandom(32)
    iv=os.urandom(12)
    header=encoded(json.dumps(dict(kid=ticket['kid'],alg='RSA-OAEP-256',enc='A256GCM')).encode())
    wrapped=pub.encrypt(key,padding.OAEP(padding.MGF1(hashes.SHA256()),hashes.SHA256(),None))
    body=AESGCM(key).encrypt(iv,b'{"op":"login","password":"demo"}',header.encode())
    return '.'.join([header,encoded(wrapped),encoded(iv),encoded(body[:-16]),encoded(body[-16:])])


class AuthBox(unittest.TestCase):
    def test_once(self):
        payload=message(auth_box.issue('browser'))
        self.assertEqual(auth_box.unwrap(payload,'browser')['password'],'demo')
        self.assertRaises(ValueError,auth_box.unwrap,payload,'browser')

    def test_wrong_session(self):
        self.assertRaises(ValueError,auth_box.unwrap,message(auth_box.issue('browser')),'other')

    def test_expired(self):
        payload=message(auth_box.issue(''))
        with patch.object(auth_box.time,'monotonic',return_value=auth_box.time.monotonic()+61):
            self.assertRaises(ValueError,auth_box.unwrap,payload,'')

    def test_tampered(self):
        from cryptography.exceptions import InvalidTag
        payload=message(auth_box.issue(''))
        self.assertRaises(InvalidTag,auth_box.unwrap,payload.rsplit('.',1)[0]+'.'+encoded(bytes(16)),'')
