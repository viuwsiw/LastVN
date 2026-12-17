"""Telegram OIDC. No redirects, no secrets in URLs or exception logs."""

import base64
import hashlib
import http.client
import json
import os
import secrets
from urllib.parse import quote, urlencode

import jwt

ISSUER = "https://oauth.telegram.org"
CALLBACK = "https://lastvn.ru/auth/telegram/callback"
ALGS = ("RS256", "ES256", "EdDSA", "ES256K")


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def request(path, body=None, headers=None):
    ip = os.environ.get("LASTVN_WEB_IPV4")
    con = http.client.HTTPSConnection("oauth.telegram.org", timeout=5,
                                      source_address=(ip, 0) if ip else None)
    try:
        con.request("POST" if body else "GET", path, body, headers or {})
        response = con.getresponse()
        data = response.read(65537)
        if response.status != 200 or len(data) > 65536:
            raise ValueError()
        return json.loads(data)
    finally:
        con.close()


class Telegram:
    def __init__(self, client, secret):
        self.client, self.secret = client, secret

    def begin(self, db, browser, intent, now):
        state, verifier, nonce = [secrets.token_urlsafe(32) for _ in range(3)]
        db.execute(
            "INSERT INTO oidc VALUES(?,?,?,?,?,?)",
            (digest(state), digest(browser), verifier, nonce, intent, now + 300),
        )
        challenge = (
            base64.urlsafe_b64encode(bytes.fromhex(digest(verifier)))
            .decode()
            .rstrip("=")
        )
        return (
            ISSUER
            + "/auth?"
            + urlencode(
                {
                    "client_id": self.client,
                    "response_type": "code",
                    "redirect_uri": CALLBACK,
                    "scope": "openid profile",
                    "state": state,
                    "nonce": nonce,
                    "code_challenge_method": "S256",
                    "code_challenge": challenge,
                },
                quote_via=quote,
            )
        )

    def verify(self, code, verifier, nonce):
        auth = base64.b64encode(f"{self.client}:{self.secret}".encode()).decode()
        body = urlencode(
            {
                "client_id": self.client,
                "code": code,
                "grant_type": "authorization_code",
                "redirect_uri": CALLBACK,
                "code_verifier": verifier,
            }
        )
        raw = request(
            "/token",
            body,
            {
                "Content-Type": "application/x-www-form-urlencoded",
                "Authorization": "Basic " + auth,
            },
        )["id_token"]
        header = jwt.get_unverified_header(raw)
        alg = header["alg"]
        if alg not in ALGS:
            raise ValueError()
        (key,) = [
            k
            for k in request("/.well-known/jwks.json")["keys"]
            if k["kid"] == header["kid"]
            and k["alg"] == alg
            and k.get("use", "sig") == "sig"
        ]
        claims = jwt.decode(
            raw,
            jwt.PyJWK(key).key,
            algorithms=[alg],
            audience=self.client,
            issuer=ISSUER,
            options={
                "strict_aud": True,
                "require": ["exp", "iat", "sub", "nonce", "id"],
            },
        )
        if not secrets.compare_digest(claims["nonce"], nonce) or not claims["sub"]:
            raise ValueError()
        if type(claims["id"]) is not int or not 0 < claims["id"] < 2**63:
            raise ValueError()
        return claims["sub"], claims["id"], claims.get("preferred_username", "")
