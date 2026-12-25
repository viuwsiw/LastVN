"""DE phishing protection. Exact DNS names only. No browsing data is sent upstream."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import sys
import tempfile
import urllib.request
from datetime import datetime, timezone

sys.path.insert(0, str(Path(__file__).resolve().parent))
import warning404 as warning

SOURCE = 'https://phishing.army/download/phishing_army_blocklist.txt'
ASSETS = Path('/usr/local/share/xray')
FILE = 'lastvn-phishing.dat'
REF = 'ext:' + FILE + ':PHISHING'
BACK = Path('/root/lastvn-phishing-v1')
TEST = 'amiprotected.it'
NAME = re.compile(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}')
PROTECTED = {'google.com','www.google.com','github.com','yandex.ru','ya.ru','gosuslugi.ru',
             'vk.com','t.me','cloudflare.com','pages.dev','github.io','phishing.army','docs.google.com'}


def parse(raw, now):
    text = raw.decode('utf-8')
    count = re.search(r'^# Entries: (\d+)\s*$', text, re.M)
    stamp = re.search(r'^# Generated: ([0-9T:-]+)Z\s*$', text, re.M)
    if not stamp or not count or '# Format: domains; version=1' not in text:
        raise ValueError('Unexpected list format')
    published = datetime.fromisoformat(stamp[1]).replace(tzinfo=timezone.utc)
    if not -900 <= (now-published).total_seconds() <= 48*3600:
        raise ValueError('Stale list or wrong system clock')
    hosts = {line.strip().lower() for line in text.splitlines() if line.strip() and not line.startswith('#')}
    if not 10000 <= len(hosts) == int(count[1]) <= 400000 or TEST not in hosts:
        raise ValueError('Unexpected list size or missing test host')
    if any(not NAME.fullmatch(h) for h in hosts):
        raise ValueError('Invalid hostname in feed')
    if PROTECTED & hosts or any(h == 'lastvn.ru' or h.endswith('.lastvn.ru') for h in hosts):
        raise ValueError('Protected service listed, review feed')
    return sorted(hosts)


def download():
    with urllib.request.urlopen(SOURCE, context=ssl.create_default_context(), timeout=25) as response:
        if response.geturl() != SOURCE or response.status != 200:
            raise ValueError('Unexpected source')
        data = response.read(16*1024*1024+1)
    if len(data) > 16*1024*1024:
        raise ValueError('Oversized feed')
    return parse(data, datetime.now(timezone.utc))


def field(key, data):
    length = len(data)
    prefix = bytearray([key])
    while length >= 128:
        prefix.append(128 | (length & 127))
        length >>= 7
    prefix.append(length)
    return bytes(prefix)+data


def geosite(hosts):
    # Xray GeoSiteList → GeoSite → Domain.Full (3). No regex or suffix matching.
    entries = b''.join(field(18,b'\x08\x03'+field(18,h.encode('ascii'))) for h in hosts)
    return field(10,field(10,b'PHISHING')+entries)


def configure(body):
    cfg = json.loads(body)
    rules = cfg['routing']['rules']
    if any(REF in r.get('domain',[]) for r in rules):
        raise ValueError('Unmanaged phishing rules')
    if warning.gateway(body) != body:
        raise ValueError('Update warning404 first')
    i, = [i for i,r in enumerate(rules) if r.get('outboundTag') == warning.TAG]
    for r in rules[i:i+3]:
        r['domain'].append(REF)
    return (json.dumps(cfg, ensure_ascii=False, indent=2)+'\n').encode()


def unfiltered(body):
    cfg = json.loads(body)
    for rule in cfg['routing']['rules']:
        if REF in rule.get('domain',[]):
            rule['domain'].remove(REF)
    plain = (json.dumps(cfg, ensure_ascii=False, indent=2)+'\n').encode()
    if configure(plain) != body:
        raise ValueError('Inconsistent phishing rules')
    return plain


def install(action):
    from split_policy import safe_input
    from portal_alt import validate
    import de_dual as de
    from warning_check import verify_gateway
    gw = warning.GW
    safe_input(gw)
    before = gw.read_bytes()
    asset = ASSETS/FILE
    if BACK.is_symlink() or (BACK.exists() and (BACK.stat().st_uid or BACK.stat().st_mode & 0o077)):
        raise ValueError('Unsafe backup')
    if asset.is_symlink() or asset.exists() != BACK.exists():
        raise ValueError('Unexpected asset or snapshot')
    active = BACK.exists()
    if active:
        safe_input(asset)
        safe_input(BACK/gw.name)
        original = (BACK/gw.name).read_bytes()
        if configure(original) != before:
            raise ValueError('Gateway changed since install, refusing overwrite')
        old = asset.read_bytes()
    else:
        if action in ('update','rollback'):
            raise ValueError('No phishing installation')
        original, old = before, None
    after = original if action == 'rollback' else configure(original)
    if action == 'rollback':
        new = None
    else:
        hosts = download()
        new = geosite(hosts)
        if old and not len(old)*0.50 <= len(new) <= len(old)*2:
            raise ValueError('Unexpected feed size change')
        print('EXACT_HOSTS',len(hosts),'SHA256',hashlib.sha256(new).hexdigest())
    if not de.ready(gw):
        raise RuntimeError('Gateway unavailable')
    with tempfile.TemporaryDirectory(dir=ASSETS) as tmp:
        staged = Path(tmp)/FILE
        if new:
            staged.write_bytes(new)
            staged.chmod(0o644)
        for item in ASSETS.iterdir():
            if item.is_file() and item.name != FILE:
                (Path(tmp)/item.name).symlink_to(item)
        os.environ['XRAY_LOCATION_ASSET'] = tmp
        try:
            validate(gw,after)
        finally:
            os.environ['XRAY_LOCATION_ASSET'] = str(ASSETS)
        if old == new and before == after:
            print('UNCHANGED')
            return
        if action == 'check':
            print('CHECK_OK')
            return
        if gw.read_bytes()!=before or (asset.read_bytes() if asset.exists() else None)!=old:
            raise ValueError('Concurrent update')
        if not active:
            with tempfile.TemporaryDirectory(dir=BACK.parent) as temp:
                (Path(temp)/gw.name).write_bytes(before)
                Path(temp).rename(BACK)
        try:
            if new:
                staged.replace(asset)
            if after != before:
                de.atomic(gw,after)
            de.restart([gw])
            verify_gateway(json.loads(after))
            if new:
                verify_gateway(json.loads(after), TEST.encode('ascii'))
        except BaseException:
            if gw.read_bytes() == after and after != before:
                de.atomic(gw,before)
            if old:
                staged.write_bytes(old)
                staged.chmod(0o644)
                staged.replace(asset)
            elif asset.exists():
                asset.unlink()
            if not active:
                BACK.rename(str(BACK)+'.failed-'+os.urandom(5).hex())
            de.restart([gw])
            raise
    if action == 'rollback':
        asset.unlink()
        BACK.rename(str(BACK)+'.restored-'+os.urandom(5).hex())
    print('PHISHING',action,'OK')


if __name__ == '__main__':
    import fcntl
    parser = argparse.ArgumentParser()
    parser.add_argument('action',choices=['check','apply','update','rollback'])
    args = parser.parse_args()
    if os.geteuid():
        sys.exit('DE root required')
    os.umask(0o077)
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        install(args.action)
