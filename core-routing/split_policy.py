"""LastVN §3.8. Rebuild only the managed DE/RU policy, never client data."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import portal_alt as web
from portal_route import de, GEN, WEB_RULES, WEB_IP_RULES, WEB_DIRECT
from ru6 import INNER, SOCKS, ipv4_only

RU_PATH = Path('/etc/lastvn-ru6/egress.json')
RU_SERVICE = 'lastvn-ru6-egress'
SITES = json.loads(Path(__file__).with_name('sites.json').read_text())


def field(tag, **conditions):
    return dict(type='field', outboundTag=tag, **conditions)


JITSI = field('ru-v4', ip=['91.201.248.220/32'], port='10000', network='udp,tcp')
DOMAIN = field('direct', domain=['regexp:.+'])
GEO = field('ru-v4', ip=['geoip:ru'])
V6 = field('direct', ip=['2000::/3'])
V4 = field('direct', ip=['0.0.0.0/0'])
DENY = field('block', network='tcp,udp')
FAKE = field('block', ip=['198.18.0.0/15'])
DE_NAMES = list(dict.fromkeys(SITES['diagnostics'] + SITES['ProxySites'] + SITES['additionalNL']))
EXPLICIT = field('direct', domain=DE_NAMES)


def rebuild(cfg):
    """The portal and meters are a mandatory prefix. Reject unknown policies."""
    outs = cfg['outbounds']
    ru, = [o for o in outs if o.get('tag') == 'ru-v4']
    server, = ru['settings'].get('servers', [ru['settings']])
    if ru['protocol'] != 'socks' or (server['address'], server['port']) != (INNER['ru'], SOCKS):
        raise ValueError('Unknown RU link')
    direct, = [o for o in outs if o.get('tag') == 'direct']
    sock = direct.get('streamSettings', {}).get('sockopt', {})
    if sock.get('domainStrategy') != 'ForceIP' or not sock.get('happyEyeballs', {}).get('prioritizeIPv6'):
        raise ValueError('Expected existing DE dual stack')
    if [o['protocol'] for o in outs if o.get('tag') == 'block'] != ['blackhole']:
        raise ValueError('Missing block outbound')
    routing = cfg['routing']
    if routing['domainStrategy'] != 'IPOnDemand':
        raise ValueError('Custom DNS policy')
    rules = routing['rules']
    start = rules.index(WEB_RULES[0])
    prefix = rules[:start]
    if any(not r.get('outboundTag','').startswith('lastos-limit-') for r in prefix):
        raise ValueError('Unknown accounting prefix')
    pos = start + 4
    if rules[start:pos] != WEB_RULES + WEB_IP_RULES:
        raise ValueError('Missing dedicated LastVN routes')
    split = rules.index(WEB_DIRECT)
    guards = []
    for r in rules[pos:split]:
        if r == EXPLICIT and r == rules[split-1]:
            continue
        if r.get('outboundTag') != 'block':
            raise ValueError('Custom rule before RU')
        if r not in guards:
            guards.append(r)
    if not any('geoip:private' in r.get('ip', []) for r in guards):
        raise ValueError('Missing private address protection')
    russian = rules[split+1]
    names = russian['domain']
    if russian != field('ru-v4', domain=names) or 'domain:ru' not in names:
        raise ValueError('Custom RU domains')
    # Preserve operator additions, including domains absent from the bundled list.
    excluded = set(DE_NAMES + SITES['local'])
    bundled = [d for d in SITES['DirectSites'] if d not in excluded]
    ru_names = list(dict.fromkeys(names + bundled))
    old = [JITSI, DOMAIN, GEO, V6, V4, DENY]
    new = [JITSI, DOMAIN, FAKE, GEO, field('direct', ip=['2000::/3','0.0.0.0/0']), DENY]
    if rules[split+2:] not in (old, new):
        raise ValueError('Custom routing tail preserved')
    rules[:] = [*prefix, *WEB_RULES, *WEB_IP_RULES, *guards, EXPLICIT, WEB_DIRECT,
                field('ru-v4', domain=ru_names), *new]


def gateway_domains(path, body):
    """Metered DE layout: edit only the existing gateway's RU domain list."""
    if path != de.GW:
        raise ValueError('Expected limits gateway')
    cfg = json.loads(body)
    if [o.get('protocol') for o in cfg['outbounds'] if o.get('tag') == 'ru-v4'] != ['socks']:
        raise ValueError('Expected one ru-v4 SOCKS exit')
    rules = cfg['routing']['rules']
    targets = [i for i, r in enumerate(rules)
               if r.get('outboundTag') == 'ru-v4' and 'domain:ru' in r.get('domain', [])]
    if len(targets) != 1:
        raise ValueError('Expected one RU domain rule')
    pos = targets[0]
    names = rules[pos]['domain']
    if not isinstance(names, list) or rules[pos] != field('ru-v4', domain=names):
        raise ValueError('Unexpected RU rule conditions')
    if DOMAIN not in rules[pos+1:] or DOMAIN in rules[:pos]:
        raise ValueError('Unexpected DE fallback order')
    excluded = set(DE_NAMES + SITES['local'] + names)
    for r in rules[:pos]:
        excluded.update(r.get('domain', []))
    additions = [d for d in SITES['DirectSites'] if d not in excluded]
    print('RU_DOMAINS', len(names), 'ADD', len(additions))
    if not additions:
        return body
    names.extend(additions)
    return (json.dumps(cfg, indent=2, ensure_ascii=False)+'\n').encode()


def transform(path, body):
    cfg = json.loads(body)
    if path == RU_PATH:
        inbound, = cfg['inbounds']
        if (inbound['protocol'], inbound['listen'], inbound['port']) != ('socks', INNER['ru'], SOCKS):
            raise ValueError('Unknown RU listener')
        ipv4_only(cfg)
    else:
        if web.website(path, body) != body:
            raise ValueError('Finish web-apply first')
        rebuild(cfg)
    return body if cfg == json.loads(body) else (json.dumps(cfg, indent=2, ensure_ascii=False)+'\n').encode()


def health(role):
    if role == 'de-domains':
        if not de.ready(de.GW):
            raise RuntimeError('Limits gateway unavailable')
    elif role == 'de':
        if not all(de.ready(p) for p in de.UNITS):
            raise RuntimeError('DE services unavailable')
        for alternate in (False, True):
            web.route.probe(de.XRAY, check=web.verify, alternate=alternate)
    else:
        sp.run(['systemctl','is-active','--quiet',RU_SERVICE], check=True)
        if INNER['ru'] not in sp.check_output(['ss','-Hlt','sport = :'+str(SOCKS)], text=True):
            raise RuntimeError('RU listener unavailable')


def restart(role):
    if role == 'de-domains':
        de.restart([de.GW])
    elif role == 'de':
        de.restart(de.UNITS)
    else:
        sp.run(['systemctl','restart',RU_SERVICE], check=True, timeout=60)
        time.sleep(2)
    health(role)


ROOT = Path('/root')


def safe_input(p):
    if p.is_symlink() or not p.is_file() or p.stat().st_uid or p.stat().st_mode & 0o022:
        raise ValueError('Unsafe input')


def install(role, action):
    paths, folder, update = {
        'de': (list(de.UNITS), 'lastvn-split-v2-de', transform),
        'ru': ([RU_PATH], 'lastvn-split-v1-ru', transform),
        'de-domains': ([de.GW], 'lastvn-de-domains-v1', gateway_domains),
    }[role]
    backup = ROOT/folder
    if backup.is_symlink() or (backup.exists() and (backup.stat().st_uid or backup.stat().st_mode & 0o077)):
        raise ValueError('Unsafe backup')
    for p in paths:
        safe_input(p)
    before = {p:p.read_bytes() for p in paths}
    if action == 'rollback':
        after = {p:(backup/p.name).read_bytes() for p in paths}
        if any(before[p] != update(p, after[p]) for p in paths):
            raise ValueError('Refusing stale rollback')
    else:
        after = {p:update(p,b) for p,b in before.items()}
        if role == 'de':
            if web.domain_website(GEN, GEN.read_bytes()) != GEN.read_bytes():
                raise ValueError('Unknown limits generator')
            def shared(p):
                return [r for r in json.loads(after[p])['routing']['rules']
                        if not r['outboundTag'].startswith('lastos-limit-') and 'inboundTag' not in r and 'user' not in r]
            if shared(de.MAIN) != shared(de.GW):
                raise ValueError('DE policy mismatch')
    if role == 'de-domains':
        os.environ['XRAY_LOCATION_ASSET'] = '/usr/local/share/xray'
    if role == 'ru':
        if not Path(de.XRAY).is_file():
            de.XRAY = '/usr/local/lib/lastvn-direct/xray'
            os.environ['XRAY_LOCATION_ASSET'] = '/usr/local/lib/lastvn-direct'
        else:
            os.environ['XRAY_LOCATION_ASSET'] = '/usr/local/share/xray'
    for p,body in after.items():
        web.validate(p, body)
    if action != 'rollback':
        health(role)
    if before == after or action == 'check':
        print(role, 'UNCHANGED' if before == after else 'CHECK_OK')
        return
    if action == 'apply':
        if backup.exists():
            raise ValueError('Existing snapshot preserved')
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            for p,b in before.items():
                (Path(tmp)/p.name).write_bytes(b)
            Path(tmp).rename(backup)
        print('BACKUP',backup,flush=True)
    written = []
    try:
        for p in paths:
            if p.read_bytes() != before[p]:
                raise RuntimeError('Concurrent update')
            if before[p] != after[p]:
                de.atomic(p,after[p])
                written.append(p)
        if any(p.read_bytes()!=after[p] for p in paths):
            raise RuntimeError('Concurrent update')
        restart(role)
    except BaseException:
        for p in reversed(written):
            if p.read_bytes() == after[p]:
                de.atomic(p,before[p])
        if written:
            restart(role)
        if action == 'apply' and all(p.read_bytes()==before[p] for p in paths):
            backup.rename(str(backup)+'.failed-'+os.urandom(5).hex())
        raise
    if action == 'rollback':
        backup.rename(str(backup)+'.restored-'+os.urandom(5).hex())
    print(role,action,'OK')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('role',choices=['ru','de','de-domains'])
    parser.add_argument('action',choices=['check','apply','rollback'])
    args = parser.parse_args()
    if os.geteuid():
        sys.exit('Run as root')
    os.umask(0o077)
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
        install(args.role,args.action)
