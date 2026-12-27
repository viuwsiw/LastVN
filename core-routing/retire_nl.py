"""Remove the retired NL peer from RU's lv-ru6 without cycling the DE link."""
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import wss_mtu as m
from link_pace import IFACE, DE, need, run, verify

NL = 'fd42:4c56:72::2/128'
GERMANY = DE + '/128'
BACK = Path('/root/lastvn-nl-peer-v1.json')


def clean(body, de):
    parts = re.split(rb'(?im)(?=^[ \t]*\[peer\][ \t]*(?:#.*)?\r?$)', body)
    kept = [parts[0]]
    nl = None
    for part in parts[1:]:
        fields = {}
        for line in part.decode().splitlines()[1:]:
            line = line.partition('#')[0].strip()
            if line:
                key, eq, value = line.partition('=')
                key = key.strip().lower()
                need(eq and key not in fields, 'UNEXPECTED_PEER_FIELDS')
                fields[key] = value.strip()
        if fields.get('allowedips') == NL:
            need(nl is None and set(fields) == {'publickey', 'allowedips'}, 'CHECK_NL_CONFIG')
            nl = fields['publickey']
            need(re.fullmatch(r'[A-Za-z0-9+/]{43}=', nl) and nl != de, 'CHECK_NL_KEY')
        else:
            kept.append(part)
    result = b''.join(kept)
    m.candidate(result, False, de)  # Validate the remaining DE peer, keep MTU unchanged.
    return result, nl


def peers():
    verify(False)
    result = {}
    for row in run('wg', 'show', IFACE, 'allowed-ips').splitlines():
        key, *ips = row.split()
        need(len(ips) == 1 and ips[0] in (GERMANY, NL) and ips[0] not in result,
             'UNEXPECTED_RU_PEER')
        result[ips[0]] = key
    return result


def inactive(key):
    def value(field):
        return dict(line.split() for line in run('wg', 'show', IFACE, field).splitlines()).get(key)
    last = int(value('latest-handshakes'))
    need(last == 0 or time.time() - last > 300, 'NL_RECENTLY_ACTIVE')
    need(value('persistent-keepalive') == 'off' and value('preshared-keys') == '(none)',
         'CUSTOM_NL_SETTINGS')
    endpoint = value('endpoints')
    need(endpoint == '(none)' or re.fullmatch(r'127\.0\.0\.1:\d+', endpoint), 'CUSTOM_NL_ENDPOINT')


def route():
    rows = json.loads(run('ip', '-j', '-6', 'route', 'show', 'table', 'main', 'exact', NL))
    if not rows:
        return False
    r = rows[0]
    need(len(rows) == 1 and r.get('dev') == IFACE and r.get('metric') == 1024
         and r.get('protocol', 'boot') == 'boot' and not r.get('flags')
         and not (set(r) - {'dev', 'dst', 'protocol', 'metric', 'flags', 'pref'})
         and r.get('pref', 'medium') == 'medium', 'CUSTOM_NL_ROUTE')
    return True


def restore(state):
    old = state['config'].encode()
    de, nl = state['de'], state['live']
    after, configured = clean(old, de)
    current = m.private(m.CONF)
    live = peers()
    need(current in (old, after) and live[GERMANY] == de and live.get(NL) in (None, nl)
         and (not nl or (nl != de and configured in (nl, None)))
         and (state['route'] or not route()), 'LATER_CHANGE_PRESERVED')
    if current != old:
        m.changed(after, old)
    if nl and NL not in live:
        run('wg', 'set', IFACE, 'peer', nl, 'allowed-ips', NL)
    if state['route'] and not route():
        run('ip', '-6', 'route', 'add', NL, 'dev', IFACE)
    need(peers().get(NL) == nl and route() == state['route'], 'NL_RESTORE_FAILED')
    print('NL_CONFIG_RESTORED')


def retire(action):
    need(m.mtu() == m.OLD, 'ROLL_BACK_MTU_FIRST')
    if action == 'rollback':
        restore(json.loads(m.private(BACK)))
        return
    live = peers()
    de, nl = live[GERMANY], live.get(NL)
    old = m.private(m.CONF)
    after, configured = clean(old, de)
    need(not nl or configured in (None, nl), 'NL_KEY_MISMATCH')
    if nl:
        inactive(nl)
    has_route = route()
    if not (configured or nl):
        need(not has_route, 'UNOWNED_NL_ROUTE')
        print('NL_ALREADY_ABSENT')
        return
    state = dict(config=old.decode(), de=de, live=nl, route=has_route)
    print('NL_FOUND file=%d live=%d route=%d' % (bool(configured), bool(nl), has_route))
    if action == 'check':
        return
    if not BACK.exists():
        with BACK.open('xb') as f:
            f.write(json.dumps(state).encode())
            f.flush()
            os.fsync(f.fileno())
    need(json.loads(m.private(BACK)) == state, 'NL_BACKUP_CONFLICT')
    need(peers() == live and route() == has_route and m.private(m.CONF) == old, 'CONCURRENT_EDIT')
    if nl:
        inactive(nl)
    try:
        if configured:
            m.changed(old, after)
        if nl:
            run('wg', 'set', IFACE, 'peer', nl, 'remove')
        if has_route:
            run('ip', '-6', 'route', 'del', NL, 'dev', IFACE, 'metric', '1024')
        need(peers() == {GERMANY: de} and not route() and m.private(m.CONF) == after,
             'NL_REMOVE_FAILED')
        need(m.inspect_link(False) == de, 'DE_LINK_CHANGED')
    except BaseException:
        restore(state)
        raise
    print('NL_REMOVED DE_LINK_OK')


if __name__ == '__main__':
    try:
        need(os.geteuid() == 0 and not Path('/etc/lastvn-central-de').exists(), 'RU_ROOT_ONLY')
        need(len(sys.argv) == 2 and sys.argv[1] in ('check', 'apply', 'rollback'), 'USE_CHECK_APPLY_ROLLBACK')
        os.umask(0o077)
        with open('/run/lastvn-link-pace.lock', 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            retire(sys.argv[1])
    except RuntimeError as err:
        sys.exit(str(err))
    except (OSError, ValueError, TypeError, sp.SubprocessError) as err:
        sys.exit('NL_STOPPED ' + type(err).__name__)
