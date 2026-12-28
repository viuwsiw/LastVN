#!/usr/bin/env python3
"""LastOS per-account queues. Mbps, decimal. Never read or log client addresses."""
import json
import subprocess as sp
import sys
import time
import tempfile
import uuid
from pathlib import Path

ROOT = 'ab00:'
STATE = Path('/run/lastvn-hq')
POLICY = Path('/etc/lastvn-hq.json')
XRAY = Path('/usr/local/etc/xray/config.json')
LIMITS = Path('/etc/lastos-limits.json')


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def legacy_device(inbound, limits):
    # feature/client-qos creates one independent XHTTP credential per port.
    port = inbound.get('port')
    clients = [c for c in inbound.get('settings', {}).get('clients', [])
               if c.get('email') not in limits]
    stream = inbound.get('streamSettings', {})
    return (inbound.get('protocol') == 'vless' and type(port) is int
            and 18443 <= port <= 65535 and inbound.get('tag') == f'device-qos-{port}'
            and stream.get('network') == 'xhttp' and stream.get('security') == 'reality'
            and len(clients) == 1 and clients[0].get('email','').startswith('device-qos-'))


def accounts(config, limits, excluded=None):
    users, ids, routes = {}, {}, {}
    copies = []
    outs = {o.get('tag'): o for o in config['outbounds']}
    for inbound in config['inbounds']:
        if inbound['protocol'] != 'vless':
            continue
        tag = inbound['tag']
        if legacy_device(inbound, limits):
            # Older cmd_add copied regular accounts onto every inbound.
            # Only accept copies also validated on a managed inbound.
            for device in inbound['settings']['clients']:
                key = uuid.UUID(device['id'])
                if device['email'] in limits:
                    copies.append((key, device['email'], tag))
                else:
                    require(key not in ids, 'Legacy UUID collision')
                    ids[key] = None
            if excluded is not None:
                excluded.append(inbound['port'])
            continue
        for c in inbound['settings']['clients']:
            name = c['email']
            key = uuid.UUID(c['id'])
            require(ids.setdefault(key, name) == name, 'UUID with conflicting accounts')
            require(name in limits, 'Missing LastOS account on inbound ' + tag)
            if limits[name].get('blocked'):
                continue
            port = limits[name]['port']
            require(type(port) is int and 16100 <= port < 17100, 'Unexpected meter port')
            require(users.setdefault(port, name) == name, 'Shared account port')
            for r in config['routing']['rules']:
                if tag not in r.get('inboundTag', [tag]) or name not in r.get('user', [name]):
                    continue
                dest = r.get('outboundTag', '')
                if outs.get(dest, {}).get('protocol') == 'blackhole':
                    continue
                require(dest == 'lastos-limit-' + name and r.get('user') == [name]
                        and not set(r) - {'type','user','inboundTag','outboundTag','ruleTag'},
                        'Uncovered VLESS route on ' + tag)
                o = outs[dest]
                peer, = o['settings'].get('vnext', [o['settings']])
                require(o['protocol'] == 'vless' and peer['address'] == '127.0.0.1'
                        and peer['port'] == port and not o.get('proxySettings')
                        and not o.get('streamSettings', {}).get('sockopt', {}).get('dialerProxy'),
                        'Unexpected outbound for meter')
                routes[name] = port
                break
            else:
                raise ValueError('Missing VLESS route on ' + tag)
    for key, name, tag in copies:
        require(ids.get(key) == name, 'Unverified account copy on ' + tag)
    require(any(n is not None for n in ids.values()) and set(routes) == {n for n, s in limits.items() if not s.get('blocked')},
            'Active account mismatch')
    return sorted(users)


def validate(cfg, ports):
    require(cfg.get('scheduler','reserved') in ('reserved','demand','smart'), 'Invalid scheduler')
    require(cfg.get('flow_limit',8) in (8,16,32) and type(cfg.get('flow_limit',8)) is int,
            'Invalid FQ flow limit')
    for k in ('link','pool','cir','pir','reserve','interval'):
        require(type(cfg[k]) is int and cfg[k] > 0, 'Invalid ' + k)
    require(type(cfg['shared']) is bool and cfg['interval'] <= 60, 'Invalid mode or interval')
    require(cfg['cir'] <= cfg['pir'] <= cfg['pool'] <= cfg['link'] - cfg['reserve'],
            'Invalid rate or reserve')
    if cfg.get('scheduler') == 'smart':
        target = cfg.get('target_mbps')
        require(cfg['shared'] and type(target) is int and 2 <= target <= cfg['pir'],
                'Smart needs a shared pool and a valid account target')
        require(not cfg.get('priority_accounts'), 'Smart uses equal account shares')
    require(len(ports) * cfg['cir'] * (2 if cfg['shared'] else 1) <= cfg['pool'],
            'Insufficient pool for guarantees')


def runtime(cfg, ports, limits):
    """Keep admission and rates consistent. Only backlogged leaves borrow."""
    validate(cfg, [])
    if cfg.get('scheduler') == 'smart':
        cfg = dict(cfg, cir=1)
    if cfg.get('scheduler') == 'demand':
        names = cfg.get('priority_accounts', [])
        require(isinstance(names, list) and all(isinstance(n,str) for n in names),
                'Invalid priority accounts')
        preferred = tuple(sorted({limits[n]['port'] for n in names if n in limits
                                  and not limits[n].get('blocked') and limits[n]['port'] in ports}))
        cfg = dict(cfg, cir=1, _preferred_ports=preferred)
    validate(cfg, ports)
    return cfg


def tc(command):
    return sp.check_output(['tc', *command.split()], text=True, timeout=8)


def roots():
    return [q for q in json.loads(tc('-j qdisc show dev lo')) if q.get('root')]


def owned():
    root, = roots()
    return root['handle'] == ROOT and root['kind'] == 'htb'


def clear():
    if (STATE/'owner').exists():
        if owned():
            tc('qdisc del dev lo root handle ab00:')
        (STATE/'owner').unlink()


def leaf(port, down):
    return 0x100 + 2*(port-16100) + down


def htb(parent, minor, rate, ceil, op, quantum=65536):
    burst = max(131072, rate * 125)
    cburst = max(131072, ceil * 125)
    tc(f'class {op} dev lo parent {ROOT}{parent} classid {ROOT}{minor:x} htb '
       f'rate {rate}mbit ceil {ceil}mbit burst {burst} cburst {cburst} quantum {quantum}')


def classifier(cfg, minor, direction, op):
    # One flower table per mask instead of a linear chain of port filters.
    # Explicit handles allow removing one subscriber without touching peers.
    base = f'filter {op} dev lo parent {ROOT} protocol ip pref '
    if cfg.get('scheduler') in ('demand','smart'):
        return base + f'{100+direction} handle {minor} flower'
    return base + str(minor) + (' flower' if op == 'add' else '')


def account(port):
    return 0x2000 + port - 16100


def smart_rates(cfg, ports, active, light=None):
    """Reserve tokens for the account, not for individual devices or directions.

    An idle parent needs only two 1 Mbit leaves. Its unused capacity remains
    available to siblings immediately, including between samples.
    """
    available = cfg['pool'] - 2 * (len(ports)-len(active))
    remaining = len(active)
    target = cfg['target_mbps']
    rates = {p:2 for p in ports if p not in active}
    # Max-min allocation. A lightly loaded subscriber keeps headroom for
    # bursts but does not reduce a busy subscriber's floor unnecessarily.
    for p,demand in sorted((light or {}).items(),key=lambda item:item[1]):
        if demand >= min(target,available//remaining):
            break
        rates[p] = demand
        available -= demand
        remaining -= 1
    share = min(target, available // max(1,remaining))
    for p in active:
        rates.setdefault(p,share)
    return rates


def smart_tick(cfg, ports, prev, row):
    old = prev.get('account_rates', {})
    active, light = set(), {}
    dt = row.get('time',0) - prev.get('time',0)
    for p in ports:
        total, queued = 0, False
        for d in (0,1):
            key = f'{ROOT}{leaf(p,d):x}'
            queued |= bool(row.get(key+'q',0))
            total += max(0,row.get(key,0)-prev.get(key,0))
        if queued or total:
            active.add(p)
        if total and not queued and 'time' in prev and 0 < dt <= 3*cfg['interval']:
            # Round up with 25% headroom. Once a stream reaches this tier
            # or queues, it can compete for the full target on the next tick.
            tier = 50 * (1 + int(total * 8e-6 * 1.25 / dt / 50))
            light[p] = min(cfg['target_mbps'],tier)
    rates = smart_rates(cfg,ports,active,light)
    # Release old guarantees before increasing any other class. Keep ceilings
    # uncapped up to PIR so an idle class never locks up bandwidth.
    for p in sorted(ports, key=lambda p:rates[p]-old.get(p,2)):
        if rates[p] != old.get(p,2):
            htb('1', account(p), rates[p], cfg['pir'], 'change')
    row['account_rates'] = rates


def update(old, cfg, ports):
    validate(cfg, ports)
    pool = cfg['pool']
    smart = cfg.get('scheduler') == 'smart'
    previous, existing = old or (None, [])
    if not old:
        require(roots()[0]['kind'] == 'noqueue', 'Foreign lo qdisc, refusing replacement')
        tc('qdisc add dev lo root handle ab00: htb default 0')
        (STATE/'owner').touch()
    else:
        require(cfg['shared'] == previous['shared'], 'Mode change requires service restart')
        require(cfg.get('scheduler','reserved') == previous.get('scheduler','reserved'),
                'Scheduler change requires service restart')
    for p in set(existing) - set(ports):
        for d in (0,1):
            m = leaf(p,d)
            tc(classifier(previous,m,d,'del'))
            tc(f'class del dev lo classid {ROOT}{m:x}')
        if smart:
            tc(f'class del dev lo classid {ROOT}{account(p):x}')
    if smart:
        # A reconfiguration invalidates sampled demand and any old rates.
        for p in set(existing) & set(ports):
            htb('1', account(p), 2, cfg['pir'], 'change')
    if previous != cfg:
        op = 'change' if old else 'add'
        if cfg['shared']:
            htb('', 1, pool, pool, op)
        if not smart:
            for d in (0,1):
                htb('1' if cfg['shared'] else '', 2+d,
                    pool//2 if cfg['shared'] else pool, pool, op)
    for p in ports:
        if p in existing and previous == cfg:
            continue
        if smart and p not in existing:
            htb('1', account(p), 2, cfg['pir'], 'add')
        for d, field in enumerate(('dst_port','src_port')):
            m = leaf(p,d)
            cid = f'{ROOT}{m:x}'
            preferred = cfg.get('scheduler') == 'demand' and p in cfg.get('_preferred_ports', ())
            parent = f'{account(p):x}' if smart else str(2+d)
            htb(parent, m, cfg['cir'], cfg['pir'], "change" if p in existing else 'add',
                131072 if preferred else 65536)
            depth = cfg.get('flow_limit',8)
            if p not in existing or depth != previous.get('flow_limit',8):
                op = 'change' if p in existing else 'add'
                tc(f'qdisc {op} dev lo parent {cid} handle {m:x}: fq limit 4096 '
                   f'flow_limit {depth} quantum 65536')
            if p not in existing:
                tc(classifier(cfg,m,d,'add') + ' '
                   f'src_ip 127.0.0.1 dst_ip 127.0.0.1 ip_proto tcp {field} {p} classid {cid}')
    return cfg, ports


def plan():
    cfg, x, limits = [json.loads(p.read_text()) for p in (POLICY, XRAY, LIMITS)]
    excluded = []
    ports = accounts(x, limits, excluded)
    if excluded and tuple(excluded) != getattr(plan, 'reported', ()):
        print('HQ_WARNING legacy XHTTP outside account QoS, ports:', *sorted(excluded), flush=True)
    plan.reported = tuple(excluded)
    cfg = runtime(cfg, ports, limits)
    capped = sum(bool(s.get('mbps')) for s in limits.values() if not s.get('blocked'))
    return (cfg, ports), capped


def release_adaptive(cfg, ports, ceilings):
    """Release only transient ceilings. Configured PIR and LastOS caps still apply."""
    if cfg.get('scheduler') == 'smart':
        return
    for port in ports:
        for d in (0,1):
            m = leaf(port,d)
            if ceilings.get(m, cfg['pir']) < cfg['pir']:
                htb(str(2+d),m,cfg['cir'],cfg['pir'],'change')
            ceilings.pop(m, None)


def serve():
    from metrics import balance, sample
    from governor import Worker
    worker = Worker()
    worker.start()
    ceilings = {}
    prev = {}
    old = None
    while True:
        try:
            new, capped = plan()
            if old:
                require(new[0]["shared"] == old[0]["shared"], "Mode change requires restart")
                require(new[0].get('scheduler','reserved') == old[0].get('scheduler','reserved'),
                        'Scheduler change requires restart')
        except (ValueError, KeyError, TypeError, OSError) as exc:
            if not old:
                raise
            if old[0].get('scheduler') == 'smart':
                smart_tick(*old,prev,{})
            release_adaptive(*old, ceilings)
            prev = {}
            print('Invalid config, retaining previous queues', type(exc).__name__, flush=True)
            (STATE/'ready').unlink(missing_ok=True)
            time.sleep(3)
            continue
        if old and not owned():
            raise RuntimeError('Lost lo root')
        if new != old:
            if old:
                release_adaptive(old[0], set(old[1]) & set(new[1]), ceilings)
            prev, ceilings = {}, {}
            old = update(old, *new)
            print('HQ_OK accounts', len(old[1]), 'legacy caps', capped, flush=True)
        try:
            current = sample(STATE, old[1], prev, tc, leaf, worker)
        except Exception as exc:
            if isinstance(exc, KeyError) and str(exc).startswith("'ab00:"):
                raise RuntimeError('Missing HTB class') from exc
            print('Metrics unavailable', type(exc).__name__, flush=True)
            if old[0].get('scheduler') == 'smart':
                smart_tick(*old,prev,{})
            release_adaptive(*old, ceilings)
            prev = {}
        else:
            if old[0].get('scheduler') == 'smart':
                smart_tick(*old,prev,current)
            elif old[0].get('scheduler') != 'demand':
                balance(*old, prev, current, leaf, htb, ceilings)
            prev = current
        (STATE/'ready').touch()
        time.sleep(old[0]['interval'])


if __name__ == '__main__':
    if sys.argv[1:] == ['clear']:
        clear()
    elif sys.argv[1:] == ['check']:
        try:
            (_, ports), capped = plan()
        except (KeyError, ValueError, TypeError) as exc:
            sys.exit(f'HQ_CONFIG_ERROR {exc}')
        print('HQ_CONFIG_OK accounts', len(ports), 'legacy caps', capped)
    elif sys.argv[1:] == ['probe']:
        from metrics import sample
        require([dev['ifname'] for dev in json.loads(sp.check_output(['ip','-j','link']))] == ['lo'], 'Expected isolated network')
        (cfg, ports), _ = plan()
        with tempfile.TemporaryDirectory() as folder:
            STATE = Path(folder)
            try:
                old = update(None, cfg, ports)
                sample(STATE, ports, {}, tc, leaf)
                update(old, cfg, [])
            finally:
                clear()
            require(roots()[0]['kind'] == 'noqueue', 'Rollback check failed')
    elif sys.argv[1:] == ['serve']:
        serve()
    else:
        sys.exit('check | serve | clear')
