"""Aggregate passive handshake counters on DE. Queue trial is strictly opt-in."""
from collections import Counter
import fcntl
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time

RUN = Path('/run/lastvn-syn-queue')
STATE = RUN / 'trial.json'
DEFAULT = Path('/proc/sys/net/core/default_qdisc')
INDEX = Path('/sys/class/net/net0/ifindex')
HANDLE = 'ef51:'


def tc(*args):
    return subprocess.check_output(['tc', *args], timeout=4)


def queues():
    return json.loads(tc('-j', '-s', 'qdisc', 'show', 'dev', 'net0'))


def root():
    return next(q for q in queues() if q.get('root'))


def counters():
    result = {}
    for name in ('netstat', 'snmp'):
        lines = (Path('/proc/net') / name).read_text().splitlines()
        for keys, values in zip(lines[::2], lines[1::2]):
            if keys.startswith(('TcpExt:', 'Tcp:')):
                result.update(zip(keys.split()[1:], map(int, values.split()[1:])))
    return Counter({k: result[k] for k in ('TCPSynRetrans', 'TCPTimeouts', 'RetransSegs')})


def services(wanted):
    found = {}
    for unit in ('lastvn-direct-ws', 'lastvn-ws', 'xray', 'lastos-limits'):
        group = Path('/sys/fs/cgroup/system.slice') / (unit + '.service')
        try:
            pids = (group / 'cgroup.procs').read_text().split()
        except OSError:
            continue
        for pid in pids:
            try:
                for fd in (Path('/proc') / pid / 'fd').iterdir():
                    try:
                        link = os.readlink(fd)
                    except OSError:
                        continue
                    if link in wanted:
                        found[link] = unit
                        if len(found) == len(wanted):
                            return found
            except OSError:
                continue
    return found


def pending():
    data = {}
    for family, name in [('v4', 'tcp'), ('v6', 'tcp6')]:
        path = Path('/proc/net') / name
        if not path.exists():
            continue
        with path.open() as stream:
            for line in stream:
                f = line.split()
                if len(f) >= 10 and f[3] in ('02', '03'):
                    key = (family, f[3], f[1], f[2], f[9])
                    data[key] = int(f[6], 16)
    return data


def observe():
    before = counters()
    first = root()
    print('PASSIVE 36s net0', first['kind'], 'default', DEFAULT.read_text().strip() if DEFAULT.exists() else 'unknown',
          'all users, sampled retry estimates', flush=True)
    old = pending()
    owners = {}
    retry, peak = Counter(), Counter()
    start = time.monotonic()
    backlog = samples = 0
    while time.monotonic() - start < 36:
        time.sleep(.35)
        now = pending()
        wanted = {f'socket:[{k[4]}]' for k in now if k[1] == '02'}
        owners = {k: v for k, v in owners.items() if k in wanted}
        missing = wanted - owners.keys()
        if missing:
            owners.update(services(missing))
        count = Counter()
        for key, n in now.items():
            family, state, local, _, inode = key
            if state == '02':
                group = 'OUT_SYN ' + owners.get(f'socket:[{inode}]', 'other')
            else:
                port = int(local.split(':')[1], 16)
                group = 'IN_SYN_RECV ' + (str(port) if port in (19450, 443) else 'other')
            group += ' ' + family
            count[group] += 1
            retry[group] += max(0, n - old.get(key, 0))
        peak |= count
        old = now
        q = root()
        if any(q[k] != first[k] for k in ('kind', 'handle')) or q['drops'] < first['drops']:
            sys.exit('QUEUE_CHANGED')
        backlog = max(backlog, q['backlog'])
        samples += 1
    print('HOST', {k: v - before[k] for k, v in counters().items()})
    for group in sorted(peak):
        print(group, 'peak_pending', peak[group], 'retry_est', retry[group])
    print('net0 samples', samples, 'peak_bytes', backlog, 'drops_delta', q['drops']-first['drops'])


def require(ok, message):
    if not ok:
        sys.exit(message)


def original():
    qs = queues()
    return (DEFAULT.exists() and len(qs) == 1 and qs[0].get('root') and qs[0]['kind'] == 'pfifo_fast'
            and qs[0]['handle'] == '0:' and DEFAULT.read_text().strip() == 'pfifo_fast')


def rollback(token=None):
    if not STATE.exists():
        return
    state = json.loads(STATE.read_text())
    if token and state['token'] != token:
        return
    require(INDEX.read_text() == state['index'], 'DEVICE_CHANGED')
    if not original():
        qs = queues()
        require(len(qs) == 1 and qs[0].get('root') and qs[0]['kind'] == 'fq_codel'
                and qs[0]['handle'] == HANDLE and DEFAULT.read_text().strip() == 'pfifo_fast'
                and qs[0].get('options') == state.get('options', qs[0].get('options')),
                'QUEUE_CHANGED_MANUAL_REVIEW')
        tc('qdisc', 'del', 'dev', 'net0', 'root', 'handle', HANDLE)
        require(original(), 'CHECK_RESTORED_QUEUE')
    STATE.unlink()
    print('RESTORED pfifo_fast')


def trial():
    require(not STATE.exists(), 'TRIAL_PENDING')
    require(original() and not root()['backlog'], 'SKIP_CUSTOM_OR_BUSY_QUEUE')
    require(not json.loads(tc('-j', 'filter', 'show', 'dev', 'net0', 'root')), 'SKIP_FILTERS')
    token = secrets.token_hex(8)
    unit = 'lastvn-queue-' + token
    script = RUN / 'net.py'
    script.write_bytes(Path(__file__).read_bytes())
    subprocess.run(['systemd-run', '--unit=' + unit, '--on-active=120s',
                    '--timer-property=AccuracySec=1s', '/usr/bin/python3', '-IB',
                    str(script), 'rollback', token], check=True, timeout=10)
    subprocess.run(['systemctl', 'is-active', '--quiet', unit+'.timer'], check=True, timeout=5)
    state = dict(token=token, index=INDEX.read_text())
    STATE.write_text(json.dumps(state))
    try:
        require(original(), 'QUEUE_CHANGED')
        tc('qdisc', 'add', 'dev', 'net0', 'root', 'handle', HANDLE, 'fq_codel')
        q = root()
        require(q['handle'] == HANDLE and q['kind'] == 'fq_codel', 'TRIAL_FAILED')
        state['options'] = q.get('options')
        temp = RUN / 'next'
        temp.write_text(json.dumps(state))
        temp.replace(STATE)
    except BaseException:
        rollback(token)
        raise
    print('TRIAL fq_codel rollback timer 120s')


if __name__ == '__main__':
    require(os.geteuid() == 0 and Path('/etc/lastvn-central-de').is_file(), 'DE_ROOT_ONLY')
    args = sys.argv[1:]
    if args == ['observe']:
        observe()
    else:
        RUN.mkdir(mode=0o700, exist_ok=True)
        require(RUN.stat().st_uid == 0 and not RUN.stat().st_mode & 0o077 and not RUN.is_symlink(),
                'PRIVATE_DIR_REQUIRED')
        with (RUN / 'lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if args == ['trial']:
                trial()
            elif args[:1] == ['rollback'] and len(args) <= 2:
                rollback(*args[1:])
            else:
                sys.exit('observe | trial | rollback')
