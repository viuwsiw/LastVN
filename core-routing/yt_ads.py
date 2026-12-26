"""Experimental exact-host block on the DE LastOS egress only."""
import argparse
import json
import os
from pathlib import Path
import stat
import subprocess as sp
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'database/vpn'))
from rollout import UNIT, active, need, replace, restart

GW = Path('/etc/lastos-limits-egress.json')
TAG = 'lastvn-yt-ads-v1'
RULE = dict(type='field', ruleTag=TAG, outboundTag='block', network='tcp,udp',
            domain=['full:ad.youtube.com', 'full:ads.youtube.com'])


def transform(data, remove=False):
    cfg = json.loads(data)
    rules = cfg['routing']['rules']
    found = [r for r in rules if r.get('ruleTag') == TAG]
    need(not found or found == [RULE], 'MANAGED_RULE_CONFLICT')
    if remove:
        if not found:
            return data
        rules.remove(RULE)
    else:
        for tag, proto in [('block', 'blackhole'), ('ru-v4', 'socks'), ('direct', 'freedom')]:
            need([o['protocol'] for o in cfg['outbounds'] if o.get('tag') == tag] == [proto],
                 'UNKNOWN_DE_OUTBOUND')
        need(any(r.get('outboundTag') == 'ru-v4' and 'domain:ru' in r.get('domain', [])
                 for r in rules), 'MISSING_DE_SPLIT')
        nodes = [i for i in cfg['inbounds'] if str(i.get('port')) == '16099'
                 and i.get('protocol') == 'vless' and i.get('listen') == '127.0.0.1']
        need(len(nodes) == 1, 'UNKNOWN_GATEWAY')
        sniff = nodes[0].get('sniffing', {})
        need(sniff.get('enabled') and not sniff.get('metadataOnly') and
             {'http', 'tls', 'quic'} <= set(sniff.get('destOverride', [])), 'CHECK_SNIFFING')
        pos = next(i for i, r in enumerate(rules) if r.get('outboundTag') in ('direct', 'ru-v4'))
        if found:
            need(rules.index(RULE) < pos, 'RULE_PRIORITY_CHANGED')
            return data
        rules.insert(pos, RULE)
    return (json.dumps(cfg, indent=2, ensure_ascii=False) + '\n').encode()


def validate(data):
    binary = Path('/usr/local/bin/xray')
    assets = '/usr/local/share/xray'
    if not binary.is_file():
        assets = '/usr/local/lib/lastvn-direct'
        binary = Path(assets) / 'xray'
    with tempfile.NamedTemporaryFile(suffix='.json', dir='/run') as f:
        f.write(data)
        f.flush()
        result = sp.run([binary, 'run', '-test', '-c', f.name], capture_output=True,
                        timeout=30, env=dict(os.environ, XRAY_LOCATION_ASSET=assets))
        need(result.returncode == 0, 'XRAY_TEST_FAILED')


def install(action):
    info = GW.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and active(UNIT), 'CHECK_DE_GATEWAY')
    before = GW.read_bytes()
    after = transform(before, action == 'rollback')
    validate(before)
    if after != before:
        validate(after)
    if action == 'check' or before == after:
        print('READY_TO_APPLY' if after != before else
              'FILTER_ABSENT' if action == 'rollback' else 'FILTER_PRESENT')
        return
    folder = Path(tempfile.mkdtemp(prefix='yt-before-', dir='/root'))
    backup = folder / 'egress.json'
    backup.write_bytes(before)
    print('BACKUP', backup, flush=True)
    need(GW.read_bytes() == before, 'GATEWAY_CHANGED')
    replace(GW, after, info)
    try:
        restart()
        need(GW.read_bytes() == after, 'GATEWAY_CHANGED')
    except BaseException:
        need(GW.read_bytes() == after, 'CONCURRENT_EDIT_CHECK_BACKUP')
        replace(GW, before, info)
        restart()
        print('PREVIOUS_CONFIG_RESTORED')
        raise
    print('FILTER_REMOVED' if action == 'rollback' else 'FILTER_APPLIED')


if __name__ == '__main__':
    import fcntl
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['check', 'apply', 'rollback'])
    args = parser.parse_args()
    with open('/run/lock/lastos-admin.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        install(args.action)
