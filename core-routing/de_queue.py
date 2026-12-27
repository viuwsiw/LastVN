"""Replace only supported egress leaves on the DE default route. No rate changes."""
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import subprocess as sp
import sys
import tempfile

STATE = Path('/run/lastvn-de-queue.json')
BIN = Path('/usr/local/sbin/lastvn-de-queue')
UNIT = Path('/etc/systemd/system/lastvn-de-queue.service')


def need(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def run(*cmd):
    return sp.check_output(cmd, timeout=20, text=True).strip()


def ethernet(dev, row):
    # Virtio NICs may be renamed (net0 on the DE host profile). Do not
    # accept a bridge, Docker endpoint or tunnel just because of its name.
    kind = row.get('linkinfo', {}).get('info_kind')
    need(row.get('ifname') == dev and row.get('link_type') == 'ether'
         and not kind and not row.get('master')
         and 'UP' in row.get('flags', []) and 'LOOPBACK' not in row['flags'],
         f'CHECK_DE_WAN dev={dev} type={row.get("link_type")} kind={kind or "native"}')


def nic():
    routes = json.loads(run('ip', '-j', '-4', 'route', 'show', 'default'))
    devs = {r.get('dev') for r in routes}
    need(len(devs) == 1, 'AMBIGUOUS_DEFAULT_ROUTE')
    dev = devs.pop()
    need(dev and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}', dev),
         'CHECK_DE_WAN invalid interface name')
    row, = json.loads(run('ip', '-j', '-d', 'link', 'show', 'dev', dev))
    ethernet(dev, row)
    return dev


def ifindex(dev):
    row, = json.loads(run('ip', '-j', 'link', 'show', 'dev', dev))
    return row['ifindex']


def queues(dev):
    rows = json.loads(run('tc', '-j', 'qdisc', 'show', 'dev', dev))
    return [q for q in rows if q.get('kind') not in ('ingress', 'clsact')]


def location(q):
    return 'root' if q.get('root') else q.get('parent')


def plan(rows):
    roots = [q for q in rows if q.get('root')]
    if len(roots) != 1:
        return []
    root = roots[0]
    kind = root['kind']
    if kind in ('htb', 'mq'):
        leaves = [q for q in rows if q != root]
        if kind == 'htb' and len(leaves) != 1:
            return []
    elif len(rows) == 1:
        leaves = [root]
    else:
        return []
    changes = []
    for q in leaves:
        at, h, k = location(q), q['handle'], q['kind']
        if not at or (at != 'root' and not re.fullmatch('[a-f0-9]*:[a-f0-9]+', at)):
            return []
        if k == 'fq_codel':
            continue
        if h == '0:' and k in ('fq', 'pfifo_fast'):
            args = [k]
        elif kind == 'htb' and k == 'pfifo' and set(q.get('options', {})) == {'limit'}:
            limit = q['options']['limit']
            if type(limit) != int or limit <= 0:
                return []
            args = ['pfifo', 'limit', str(limit)]
        else:
            return []
        handle = f'{0x5c00 + len(changes):x}:'
        if any(x['handle'] == handle for x in rows):
            return []
        changes.append(dict(parent=at, original=h, args=args, new=handle))
    return changes


def save(state):
    with tempfile.NamedTemporaryFile(mode='w', dir=STATE.parent, delete=False) as out:
        json.dump(state, out)
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, STATE)


def item(dev, change):
    match = [q for q in queues(dev) if location(q) == change['parent']]
    need(len(match) == 1, 'QUEUE_LAYOUT_CHANGED')
    return match[0]


def replace(dev, change, undo=False):
    at = change['parent']
    where = ['root'] if at == 'root' else ['parent', at]
    h = change['original'] if undo else change['new']
    args = change['args'] if undo else ['fq_codel']
    handle = [] if h == '0:' else ['handle', h]
    if undo and h == '0:' and at == 'root':
        run('tc', 'qdisc', 'del', 'dev', dev, 'root', 'handle', change['new'])
        if item(dev, change)['kind'] == args[0]:
            return item(dev, change)
    run('tc', 'qdisc', 'replace', 'dev', dev, *where, *handle, *args)
    q = item(dev, change)
    need(q['kind'] == args[0] and (not handle or q['handle'] == h), 'VERIFY_QUEUE_FAILED')
    return q


def managed(q, change):
    return (q['kind'] == 'fq_codel' and q['handle'] == change['new']
            and ('options' not in change or q.get('options') == change['options']))


def restore():
    if not STATE.exists():
        return
    state = json.loads(STATE.read_text())
    dev = state['dev']
    need(ifindex(dev) == state['index'],
         'CHECK_INTERFACE_ID')
    pending = []
    for change in reversed(state['changes']):
        q = item(dev, change)
        if managed(q, change):
            pending.append(change)
        else:
            need(q['kind'] == change['args'][0] and q.get('options') == change['before'],
                 'LATER_CHANGE_PRESERVED')
    for change in pending:
        need(managed(item(dev, change), change), 'CONCURRENT_QUEUE_CHANGE')
        replace(dev, change, True)
    STATE.unlink()
    print('DE_QUEUE_RESTORED', dev)


def configure(dev, apply):
    rows = queues(dev)
    print('WAN', dev, 'queues', sorted({q['kind'] for q in rows}), flush=True)
    if STATE.exists():
        state = json.loads(STATE.read_text())
        need(dev == state['dev'] and ifindex(dev) == state['index'] and state.get('complete') and
             all(managed(item(dev, c), c) for c in state['changes']), 'CHECK_DE_QUEUE_STATE')
        print('DE_QUEUE_ACTIVE')
        return False
    changes = plan(rows)
    if not changes:
        print('DE_QUEUE_SKIPPED', 'already fq_codel' if
              any(q['kind'] == 'fq_codel' for q in rows) and
              all(q['kind'] in ('htb', 'mq', 'fq_codel') for q in rows)
              else 'unsupported or custom layout preserved')
        return False
    if not apply:
        print('DE_QUEUE_READY', len(changes))
        return True
    state = dict(dev=dev, index=ifindex(dev), changes=[])
    try:
        for c in changes:
            q = item(dev, c)
            need(q in rows, 'CONCURRENT_QUEUE_CHANGE')
            c['before'] = q.get('options')
            state['changes'].append(c)
            save(state)
            c['options'] = replace(dev, c).get('options')
        state['complete'] = True
        save(state)
    except BaseException:
        restore()
        raise
    print('DE_QUEUE_ACTIVE', dev, len(changes))
    return True


def service(dev):
    return f"""[Unit]
Description=LastVN DE FQ-CoDel
Wants=network-online.target
After=network-online.target
ConditionPathExists=/etc/lastvn-central-de
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/python3 -IB {BIN} boot {dev}
[Install]
WantedBy=multi-user.target
"""


def installed():
    if not any(p.exists() or p.is_symlink() for p in (BIN, UNIT)):
        return False
    for p in (BIN, UNIT):
        need(p.is_file() and not p.is_symlink() and p.stat().st_uid == 0
             and not p.stat().st_mode & 0o022, 'CHECK_QUEUE_FILES')
    need(BIN.read_bytes() == Path(__file__).read_bytes(), 'CHECK_QUEUE_VERSION')
    body = UNIT.read_text()
    dev = body.split(' boot ', 1)[1].splitlines()[0]
    need(body == service(dev), 'CUSTOM_SERVICE_PRESERVED')
    return True


def uninstall():
    if installed():
        run('systemctl', 'disable', '--now', UNIT.name)
        UNIT.unlink()
        BIN.unlink()
        run('systemctl', 'daemon-reload')


def deploy(args):
    if args == ['rollback']:
        uninstall()
        restore()
        print('DE_QUEUE_ROLLBACK_OK')
        return
    dev = nic()
    if args == ['boot', dev] and Path(__file__) == BIN:
        configure(dev, True)
        return
    need(args in (['check'], ['apply']), 'USE_CHECK_APPLY_ROLLBACK')
    present = installed()
    if not configure(dev, False) or args == ['check']:
        return
    need(not present, 'CHECK_EXISTING_INSTALL')
    need(configure(dev, True), 'QUEUE_CHANGED')
    try:
        with BIN.open('xb') as f:
            f.write(Path(__file__).read_bytes())
        try:
            with UNIT.open('x') as f:
                f.write(service(dev))
        except BaseException:
            BIN.unlink()
            raise
        run('systemctl', 'daemon-reload')
        run('systemctl', 'enable', UNIT.name)
    except BaseException:
        restore()
        uninstall()
        raise
    print('DE_QUEUE_PERSISTENT')


if __name__ == '__main__':
    need(os.geteuid() == 0 and Path('/etc/lastvn-central-de').is_file(), 'DE_ROOT_ONLY')
    os.umask(0o022)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    with open('/run/lastvn-de-queue.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            deploy(sys.argv[1:])
        except RuntimeError as err:
            sys.exit(str(err))
