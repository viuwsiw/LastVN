"""One-use compact JWE for credential submissions inside the HTTPS channel."""
import base64
import hashlib
import json
import secrets
import threading
import time
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

OPS = frozenset(('register','activate','login','bind','change','reset','tgregister','tglogin','tgbind','tgunlock'))
_private = rsa.generate_private_key(public_exponent=65537,key_size=3072)
_public = base64.b64encode(_private.public_key().public_bytes(
    serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).decode('ascii')
_pending = {}
_lock = threading.Lock()


def issue(cookie):
    with _lock:
        now = time.monotonic()
        while _pending and next(iter(_pending.values()))[0] <= now:
            del _pending[next(iter(_pending))]
        if len(_pending)>=4096:
            raise ValueError('busy')
        kid = secrets.token_urlsafe(24)
        _pending[kid] = (now+60,hashlib.sha256(cookie.encode()).digest())
    return {'kid':kid,'public':_public}


def decode(part):
    return base64.b64decode(part+'='*(-len(part)%4),altchars=b'-_',validate=True)


def unwrap(payload,cookie,allowed=OPS):
    header,wrapped,iv,cipher,tag = payload.split('.')
    fields=json.loads(decode(header))
    kid=fields['kid']
    if fields!={'alg':'RSA-OAEP-256','enc':'A256GCM','kid':kid} or not isinstance(kid,str):
        raise ValueError
    with _lock:
        expires,scope=_pending.pop(kid,(0,b''))
    if expires<=time.monotonic() or scope!=hashlib.sha256(cookie.encode()).digest():
        raise ValueError
    key=_private.decrypt(decode(wrapped),padding.OAEP(
        mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None))
    nonce,mac=decode(iv),decode(tag)
    if len(key)!=32 or len(nonce)!=12 or len(mac)!=16:
        raise ValueError
    data=json.loads(AESGCM(key).decrypt(nonce,decode(cipher)+mac,header.encode('ascii')))
    if not isinstance(data,dict) or not all(isinstance(v,str) for v in data.values()) or data.get('op') not in allowed:
        raise ValueError
    return data
