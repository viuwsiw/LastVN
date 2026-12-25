"""DE phishing protection. Exact DNS names only. No browsing data is sent upstream."""
import argparse
import gzip
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import sys
import tempfile
import urllib.error
import urllib.request
from datetime import datetime, timezone, timedelta
from email.utils import parsedate_to_datetime

sys.path.insert(0, str(Path(__file__).resolve().parent))
import warning404 as warning

SOURCE = 'https://phishing.army/download/phishing_army_blocklist.txt'
DESTROY = 'https://raw.githubusercontent.com/phishdestroy/destroylist/main/rootlist/formats/primary_active/hosts.txt'
DATABASE = 'https://phish.co.za/latest/phishing-domains-ACTIVE.txt'
CHECKSUM = 'https://raw.githubusercontent.com/Phishing-Database/checksums/refs/heads/master/phishing-domains-ACTIVE.txt.sha256'
RU = ('.ru', '.xn--p1ai')
OFFICIAL = set("""
    lastvn.ru yandex.ru ya.ru mail.ru vk.ru vk.com ok.ru gosuslugi.ru mos.ru gov.ru
    nalog.ru nalog.gov.ru cbr.ru sber.ru sberbank.ru sberbank.com tbank.ru tinkoff.ru
    vtb.ru alfabank.ru gazprombank.ru raiffeisen.ru psbank.ru rshb.ru sovcombank.ru
    avito.ru wildberries.ru wb.ru ozon.ru ozon.travel cdek.ru pochta.ru
    telegram.org telegram.me t.me telegram.dog fragment.com max.ru
""".split())
BRAND = re.compile(r'(?:^|[.-])(?:gosuslugi|gosuslug[il1]|sberbank|sberonline|sber-id|tinkoff|tbank|'
                   r'alfabank|vtb-online|cdek|pochta-?rossii|avito|wildberries|ozon|telegram|lastvn)'
                   r'(?:[0-9._-]|$|login|pay|online|premium|support|verify|auth|secure|delivery)')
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


def fetch(url, limit=16*1024*1024):
    with urllib.request.urlopen(url, context=ssl.create_default_context(), timeout=25) as response:
        if response.geturl() != url or response.status != 200:
            raise ValueError('Unexpected source')
        data = response.read(limit+1)
        modified = response.headers.get('Last-Modified')
    if len(data) > limit:
        raise ValueError('Oversized feed')
    return data, modified


def database_names(raw, checksum, modified, now):
    digest = re.fullmatch(rb'([0-9a-f]{64})\s+\*?phishing-domains-ACTIVE\.txt',checksum.strip())
    if not digest or hashlib.sha256(raw).hexdigest() != digest[1].decode():
        raise ValueError('Phishing.Database checksum mismatch; retry later')
    if not modified or not -900 <= (now-parsedate_to_datetime(modified)).total_seconds() <= 72*3600:
        raise ValueError('Stale Phishing.Database feed')
    database = raw.decode('utf-8').splitlines()
    if not 10000 <= len(database) <= 1000000:
        raise ValueError('Unexpected Phishing.Database count')
    return select_names(database)


def destroy_names(destroy, now):
    lines = destroy.decode('utf-8').splitlines()
    header = re.fullmatch(r'# Destroylist - Primary Active \| hosts \| ([\d,]+) domains \| (.+) UTC',
                          lines[0] if lines else '')
    if not header:
        raise ValueError('Invalid PhishDestroy format')
    stamp = datetime.strptime(header[2], '%Y-%m-%d %H:%M').replace(tzinfo=timezone.utc)
    if not -900 <= (now-stamp).total_seconds() <= 48*3600:
        raise ValueError('Stale PhishDestroy feed')
    listed = [s[8:] for s in lines if s.startswith('0.0.0.0 ')]
    if not 10000 <= len(listed) == int(header[1].replace(',','')) <= 600000:
        raise ValueError('Unexpected PhishDestroy count')
    return select_names(listed)


def select_names(source):
    names = set()
    for line in source:
        host = line.strip().lower()
        if not (host.endswith(RU) or BRAND.search(host)) or not NAME.fullmatch(host):
            continue
        labels = host.split('.')
        if host in PROTECTED or any('.'.join(labels[i:]) in OFFICIAL for i in range(len(labels)-1)):
            continue
        names.add(host)
    if not 100 <= len(names) <= 50000:
        raise ValueError('Unexpected regional count')
    return names


SEED = Path(__file__).with_name('phishing-region.txt.gz')
SEED_DATE = datetime(2026,12,25,20,30,23,tzinfo=timezone.utc)
SEED_HASH = '101e0642196a29d308185f11bdf1679575d5cbcbc4a7e540e403e2e40d6fc2b3'
SOURCE_HASH = '198354e9a5f750189bf767c375a676ee0d9d9f6c9eb02f643f3b3a5f82569ee6'


def seed(now):
    if not -900 <= (now-SEED_DATE).total_seconds() <= 7*86400:
        return set()
    with gzip.open(SEED,'rb') as f:
        data = f.read(1024*1024)
    if hashlib.sha256(data).hexdigest() != SEED_HASH:
        raise ValueError('Bundled feed checksum mismatch')
    return select_names(data.decode('ascii').splitlines())


def supplement(key, now):
    if key == 'destroy':
        return destroy_names(fetch(DESTROY)[0],now)
    checksum,_ = fetch(CHECKSUM,1024)
    if checksum.startswith(SOURCE_HASH.encode()+b' ') and now-SEED_DATE <= timedelta(hours=72):
        names = seed(now)
        if names:
            print('DATABASE verified local copy')
            return names
    raw,modified = fetch(DATABASE, 40*1024*1024)
    return database_names(raw,checksum,modified,now)


def download(pending=None):
    now = datetime.now(timezone.utc)
    base = set(parse(fetch(SOURCE)[0],now))
    hosts = base.copy()
    for key in ('destroy','database'):
        cache = BACK/(key+'.json')
        try:
            names = supplement(key,now)
        except (OSError,ValueError,http.client.HTTPException) as exc:
            reason = 'HTTP '+str(exc.code) if isinstance(exc,urllib.error.HTTPError) else type(exc).__name__
            names = set()
            origin = 'skipped'
            if cache.is_file():
                record = json.loads(cache.read_bytes())
                if -900 <= now.timestamp()-record['time'] <= 7*86400:
                    names = select_names(record['hosts'])
                    origin = 'previous verified copy'
            if not names and key == 'database' and not BACK.exists():
                names = seed(now)
                if names:
                    origin = 'bundled 2026-12-25'
                    if pending is not None:
                        pending[key] = dict(time=SEED_DATE.timestamp(), hosts=sorted(names))
            if not names and BACK.exists() and (cache.exists() or not (BACK/'feeds-v2').exists()):
                raise ValueError(key+' unavailable, retaining installed database') from exc
            print('WARNING',key,reason,origin,len(names))
        else:
            if pending is not None:
                pending[key] = dict(time=now.timestamp(), hosts=sorted(names))
        hosts.update(names)
    print('ADDED',len(hosts-base),'RU',sum(h.endswith('.ru') for h in hosts),
          'RF',sum(h.endswith('.xn--p1ai') for h in hosts))
    return sorted(hosts)


def save_cache(pending):
    for key,record in pending.items():
        with tempfile.NamedTemporaryFile(dir=BACK,delete=False) as f:
            f.write(json.dumps(record).encode())
        Path(f.name).replace(BACK/(key+'.json'))
    (BACK/'feeds-v2').touch()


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
        pending = {}
        hosts = download(pending)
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
            if action != 'check':
                save_cache(pending)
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
    else:
        save_cache(pending)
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
        try:
            install(args.action)
        except urllib.error.HTTPError as error:
            sys.exit(f'Feed HTTP {error.code}: {error.url}. No feed installed this run. Retry later.')
