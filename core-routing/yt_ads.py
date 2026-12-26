"""Experimental exact-host block on the DE LastOS egress only."""
import argparse
import json
import os
from pathlib import Path
import stat
import subprocess as sp
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'database/vpn'))
from rollout import UNIT, active, need, replace, restart

GW = Path('/etc/lastos-limits-egress.json')
WS = Path('/etc/lastvn-direct-ws/config.json')
WS_UNIT = 'lastvn-direct-ws'
SNIFF = dict(enabled=True, routeOnly=True, destOverride=['http', 'tls', 'quic'])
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


def transform_ws(data, remove=False):
    cfg = json.loads(data)
    node, = cfg['inbounds']
    need(node.get('listen') == '127.0.0.1' and str(node.get('port')) == '19449'
         and node.get('protocol') == 'vless' and node['streamSettings']['network'] == 'ws',
         'UNKNOWN_WS1')
    rules = cfg['routing']['rules']
    # Keep ownership of any added sniffing settings explicit for rollback.
    own = dict(RULE, ruleTag=TAG + '-ws1-sniff')
    plain = dict(RULE, ruleTag=TAG + '-ws1')
    found = [r for r in rules if r.get('ruleTag') in (own['ruleTag'], plain['ruleTag'])]
    need(not found or found in ([own], [plain]), 'WS1_RULE_CONFLICT')
    if remove:
        if not found:
            return data
        if found == [own]:
            need(node.get('sniffing') == SNIFF, 'WS1_SNIFF_CHANGED')
            del node['sniffing']
        rules.remove(found[0])
    else:
        need([o['protocol'] for o in cfg['outbounds'] if o.get('tag') == 'block']
             == ['blackhole'], 'UNKNOWN_WS1_BLOCK')
        if found:
            need(rules[0] == found[0], 'WS1_RULE_PRIORITY_CHANGED')
            if found == [own]:
                need(node.get('sniffing') == SNIFF, 'WS1_SNIFF_CHANGED')
        if 'sniffing' in node:
            sniff = node['sniffing']
            need(sniff.get('enabled') and not sniff.get('metadataOnly')
                 and not sniff.get('domainsExcluded')
                 and set(SNIFF['destOverride']) <= set(sniff.get('destOverride', [])),
                 'CUSTOM_WS1_SNIFF')
            if found:
                return data
            rules.insert(0, plain)
        else:
            need(not found, 'WS1_SNIFF_MISSING')
            node['sniffing'] = SNIFF
            rules.insert(0, own)
    return (json.dumps(cfg, indent=2, ensure_ascii=False) + '\n').encode()


def restart_ws():
    sp.run(['systemctl', 'restart', WS_UNIT], timeout=90, check=True)
    time.sleep(4)
    need(active(WS_UNIT), 'WS1_NOT_READY')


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


def install(action, ws1=False):
    path, unit, modify, reload_service = GW, UNIT, transform, restart
    if ws1:
        need(WS.with_name('role').read_text().strip() == 'de', 'NOT_DE_WS1')
        path, unit, modify, reload_service = WS, WS_UNIT, transform_ws, restart_ws
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and active(unit), 'CHECK_DE_GATEWAY')
    before = path.read_bytes()
    after = modify(before, action == 'rollback')
    validate(before)
    if after != before:
        validate(after)
    if action == 'check' or before == after:
        print('READY_TO_APPLY' if after != before else
              'FILTER_ABSENT' if action == 'rollback' else 'FILTER_PRESENT')
        return
    folder = Path(tempfile.mkdtemp(prefix='yt-before-', dir='/root'))
    backup = folder / path.name
    backup.write_bytes(before)
    print('BACKUP', backup, flush=True)
    need(path.read_bytes() == before, 'GATEWAY_CHANGED')
    replace(path, after, info)
    try:
        reload_service()
        need(path.read_bytes() == after, 'GATEWAY_CHANGED')
    except BaseException:
        need(path.read_bytes() == after, 'CONCURRENT_EDIT_CHECK_BACKUP')
        replace(path, before, info)
        reload_service()
        print('PREVIOUS_CONFIG_RESTORED')
        raise
    print('FILTER_REMOVED' if action == 'rollback' else 'FILTER_APPLIED')


if __name__ == '__main__':
    import fcntl
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ws1', action='store_true', help='target only DE direct WebSocket 1')
    parser.add_argument('action', choices=['check', 'apply', 'rollback'])
    args = parser.parse_args()
    name = '/run/lastvn-direct-ws.lock' if args.ws1 else '/run/lock/lastos-admin.lock'
    with open(name, 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        install(args.action, args.ws1)
