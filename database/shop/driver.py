"""Install a private hash-pinned psycopg runtime, without changing system Python."""
import hashlib
import io
import json
import os
import platform
import sys
import urllib.request
import zipfile

BINARY={
 12:'263a24f39f26e19ed7fc982d7859a36f17841b05bebad3eb47bb9cd2dd785351',
 13:'42961609ac07c232a427da7c87a468d3c82fee6762c220f38e37cfdacb2b178d',
 14:'17bb6600e2455993946385249a3c3d0af52cd70c1c1cdbf712e9d696d0b0bf1b',
}

def fetch(url):
    with urllib.request.urlopen(url,timeout=45) as r:
        return r.read(32*1024**2)

def install(folder):
    minor=sys.version_info.minor
    if minor not in BINARY or platform.machine()!='x86_64' or sys.implementation.name!='cpython':
        raise RuntimeError('Expected Linux CPython 3.12-3.14 amd64')
    pins=[('psycopg','3.3.3','f96525a72bcfade6584ab17e89de415ff360748c766f0106959144dcbb38c698'),
          ('psycopg-binary','3.3.3',BINARY[minor])]
    if minor==12:
        pins.append(('typing-extensions','4.15.0','f0fa19c6845758ab08074a0cfa8b7aecb71c999ca73d62883bc25cc018c4e548'))
    folder.mkdir()
    for package,version,expected in pins:
        meta=json.loads(fetch(f'https://pypi.org/pypi/{package}/{version}/json'))
        url,=[row['url'] for row in meta['urls'] if row['digests']['sha256']==expected]
        if not url.startswith('https://files.pythonhosted.org/'):
            raise RuntimeError('Unexpected wheel URL')
        raw=fetch(url)
        if hashlib.sha256(raw).hexdigest()!=expected:
            raise RuntimeError('Wheel mismatch')
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            z.extractall(folder)
    for path in [folder,*folder.rglob('*')]:
        path.chmod(0o755 if path.is_dir() else 0o644)
    sys.path.insert(0,str(folder))
    import psycopg
    if psycopg.__version__!='3.3.3':
        raise RuntimeError('Wrong driver')
