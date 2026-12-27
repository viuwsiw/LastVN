"""Reversible host settings for the LastVN lv-ru6 WSS throughput trial.

The caller durably saves plan() and arms the independent watchdog BEFORE
apply(). Restore is also callable after an interrupted or partial apply.
"""
from base64 import b64decode, b64encode
import os
from pathlib import Path
import re
import signal
import stat
import tempfile
import time

from link_pace import IFACE, need, run

BRIDGE = Path('/usr/local/sbin/lastvn-ru6-ws')
SITE = Path('/etc/nginx/conf.d/lastvn-direct-ws.conf')
DROP = Path('/etc/sysctl.d/99-zz-lastvn-wss-v1.conf')
UNIT = 'lastvn-ru6-ws'
RMEM = 'net.core.rmem_max'
WMEM = 'net.ipv4.tcp_wmem'


def relay(body, de):
    # Keep release-template dependencies out of the emergency restore path.
    import link_release
    base = (link_release.HERE / 'ru6-ws.py').read_bytes().replace(b'\r\n', b'\n')
    body = body.replace(b'\r\n', b'\n')
    if de:
        body = link_release.bridge(body)
    else:
        need(body == base, 'CUSTOM_RU_BRIDGE_PRESERVED')
    anchor = b'    udp.setblocking(False)\n'
    need(body.count(anchor) == 1, 'CHECK_BRIDGE_TEMPLATE')
    # Linux reports double the value requested. Do not shrink larger buffers
    # or require CAP_NET_ADMIN in the DynamicUser service.
    result = body.replace(anchor, anchor + b'''    if udp.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) < 2097152:
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1048576)
''')
    compile(result, str(BRIDGE), 'exec')
    return result


def nginx(body):
    matches = list(re.finditer(rb'(?m)^[ \t]*location\s+=\s+/lastvn-wg6\s*\{([^{}]*)\}', body))
    need(len(matches) == 1, 'CHECK_WG6_LOCATION')
    match, = matches
    block = match[1]
    anchor = rb'(?m)^([ \t]*)proxy_pass[ \t]+http://127\.0\.0\.1:19451;[ \t]*(\r?\n)'
    need(len(re.findall(anchor, block)) == 1 and
         re.search(rb'(?m)^\s*proxy_set_header\s+Upgrade\s+\$http_upgrade;', block) and
         re.search(rb'(?m)^\s*proxy_buffering\s+off;', block) and
         not re.search(rb'(?m)^\s*(include|proxy_busy_buffers_size)\b', block),
         'CUSTOM_WG6_LOCATION_PRESERVED')
    for key, args in ((b'proxy_buffer_size', b''), (b'proxy_buffers', b'4 ')):
        existing = re.findall(rb'(?m)^[ \t]*' + key + rb'\b', block)
        if existing:
            allowed = (rb'(?m)^[ \t]*' + key + rb'[ \t]+' + (rb'4[ \t]+' if args else b'')
                       + rb'(16[kK]|64[kK]|16384|65536)[ \t]*;[ \t]*(?:#[^\r\n]*)?\r?$')
            size = re.search(allowed, block)
            need(len(existing) == 1 and size, 'CUSTOM_WG6_BUFFERS_PRESERVED')
            block = block[:size.start(1)] + b'64k' + block[size.end(1):]
        else:
            proxy = re.search(anchor, block)
            directive = proxy[1] + key + b' ' + args + b'64k;' + proxy[2]
            block = block[:proxy.start()] + directive + block[proxy.start():]
    return body[:match.start(1)] + block + body[match.end(1):]


def snapshot(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o6022,
         'UNSAFE_FILE ' + str(path))
    return dict(data=b64encode(path.read_bytes()).decode(), mode=stat.S_IMODE(info.st_mode),
                group=info.st_gid)


def replace(path, before, after):
    need(snapshot(path) == before, 'LATER_CHANGE_PRESERVED ' + str(path))
    if before == after:
        return
    if after is None:
        path.unlink()
    else:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
            tmp = Path(out.name)
            try:
                out.write(b64decode(after['data'], validate=True))
                out.flush()
                os.fchown(out.fileno(), 0, after['group'])
                os.fchmod(out.fileno(), after['mode'])
                os.fsync(out.fileno())
                out.close()
                need(snapshot(path) == before, 'CONCURRENT_EDIT ' + str(path))
                os.replace(tmp, path)
            finally:
                tmp.unlink(missing_ok=True)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def parameter(key):
    need(key in (RMEM, WMEM), 'UNKNOWN_PARAMETER')
    values = run('sysctl', '-n', key).split()
    need(len(values) == (1 if key == RMEM else 3) and all(v.isdigit() for v in values),
         'CHECK_PARAMETER ' + key)
    return ' '.join(values)


def change_parameter(key, old, new):
    need(parameter(key) == old, 'LATER_CHANGE_PRESERVED ' + key)
    if old != new:
        run('sysctl', '-w', key + '=' + new)
        need(parameter(key) == new, 'SYSCTL_FAILED ' + key)


def check_unit(de):
    command = run('systemctl', 'show', '-p', 'ExecStart', '--value', UNIT)
    need(f'/usr/bin/python3 {BRIDGE} {"de" if de else "ru"} ' in command,
         'UNEXPECTED_WSS_SERVICE')


def active(unit):
    need(run('systemctl', 'is-active', unit) == 'active', 'INACTIVE ' + unit)


def plan(de):
    check_unit(de)
    active(UNIT)
    if not de:
        active('nginx')
        run('nginx', '-t', '-q')
    need(snapshot(DROP) is None, 'WSS_SYSCTL_FILE_EXISTS')
    files = {}
    for key, path in [('bridge', BRIDGE)] + ([] if de else [('site', SITE)]):
        old = snapshot(path)
        need(old, 'MISSING ' + str(path))
        data = b64decode(old['data'])
        edited = relay(data, de) if key == 'bridge' else nginx(data)
        files[key] = [old, dict(old, data=b64encode(edited).decode())]
    params = {}
    lines = []
    for key, minimum in ((RMEM, 1 << 20), (WMEM, 16 << 20)):
        old = parameter(key)
        parts = old.split()
        parts[-1] = str(max(minimum, int(parts[-1])))
        new = ' '.join(parts)
        params[key] = [old, new]
        if old != new:
            lines.append(f'{key} = {new}\n')
    if lines:
        data = b64encode(''.join(lines).encode()).decode()
        files['drop'] = [None, dict(data=data, mode=0o644, group=0)]
    return dict(de=de, files=files, params=params)


def paths():
    return dict(bridge=BRIDGE, site=SITE, drop=DROP)


def verify_state(state, index):
    for name, pair in state['files'].items():
        need(snapshot(paths()[name]) == pair[index], 'FILE_CHANGED ' + name)
    for key, pair in state['params'].items():
        current = parameter(key)
        if index == 1:
            # lastvn-perf may select a different ceiling after boot.
            minimum = (1 << 20) if key == RMEM else (16 << 20)
            need(int(current.split()[-1]) >= minimum, 'PARAMETER_CHANGED ' + key)
        else:
            need(current == pair[0], 'PARAMETER_CHANGED ' + key)


def workers():
    pid = int(run('systemctl', 'show', '-p', 'MainPID', '--value', 'nginx'))
    need(pid > 1, 'NO_NGINX_PID')
    rows = run('ps', '--ppid', str(pid), '-o', 'pid=,args=').splitlines()
    return {row.split()[0] for row in rows if 'nginx: worker process' in row and 'shutting down' not in row}


def reload_nginx():
    run('nginx', '-t', '-q')
    old = workers()
    run('systemctl', 'reload', 'nginx')
    for _ in range(30):
        time.sleep(.2)
        if workers() - old:
            active('nginx')
            return
    raise RuntimeError('NGINX_RELOAD_FAILED')


def restart():
    # Existing RU aiohttp waits for a connected peer during SIGTERM. Bound
    # that wait without changing unit defaults or ever signalling a reused PID.
    def show(key):
        return run('systemctl', 'show', '-p', key, '--value', UNIT)

    old = int(show('MainPID'))
    pin = os.pidfd_open(old) if old > 1 else None
    try:
        run('systemctl', '--no-block', 'restart', UNIT)
        started = time.monotonic()
        forced = False
        while time.monotonic() - started < 18:
            time.sleep(.2)
            pid = int(show('MainPID'))
            if pid > 1 and pid != old and show('ActiveState') == 'active':
                return
            if (not forced and pin is not None and pid == old and
                    time.monotonic() - started >= 4 and show('ActiveState') == 'deactivating'
                    and int(show('MainPID')) == old):
                try:
                    signal.pidfd_send_signal(pin, signal.SIGKILL)
                    print('WSS_OLD_RELAY_STOP_TIMEOUT', flush=True)
                except ProcessLookupError:
                    pass
                forced = True
        raise RuntimeError('WSS_RESTART_FAILED')
    finally:
        if pin is not None:
            os.close(pin)


def apply(state):
    check_unit(state['de'])
    verify_state(state, 0)
    for key, (old, new) in state['params'].items():
        change_parameter(key, old, new)
    for name in ('drop', 'site', 'bridge'):
        if name in state['files']:
            old, new = state['files'][name]
            replace(paths()[name], old, new)
            if name == 'site' and old != new:
                reload_nginx()
    restart()
    verify_state(state, 1)


def udp_ready():
    pid = int(run('systemctl', 'show', '-p', 'MainPID', '--value', UNIT))
    rows = run('wg', 'show', IFACE, 'endpoints').splitlines()
    if pid <= 1 or len(rows) != 1:
        return False
    endpoint = rows[0].split()[-1]
    if not re.fullmatch(r'127\.0\.0\.1:\d+', endpoint):
        return False
    for line in run('ss', '-HuanmpO', 'sport = :' + endpoint.split(':')[1]).splitlines():
        size = re.search(r'\brb(\d+)\b', line)
        if (endpoint in line.split() and '127.0.0.1:51877' in line.split() and
                f'pid={pid},' in line and size and int(size[1]) >= 2097152):
            return True
    return False


def verify_active(state):
    verify_state(state, 1)
    check_unit(state['de'])
    active(UNIT)
    if not state['de']:
        active('nginx')
    need(udp_ready(), 'CHECK_UDP_BUFFER')


def restore(state):
    # One administrator edit must not prevent restoring unrelated resources.
    errors = []

    def attempt(name, fn, *args):
        try:
            fn(*args)
            return True
        except Exception:
            errors.append(name)
            return False

    def undo_file(name, old, new):
        path = paths()[name]
        if snapshot(path) != old:
            replace(path, new, old)

    def undo_parameter(key, old, new):
        if parameter(key) != old:
            change_parameter(key, new, old)

    def restore_nginx():
        try:
            active('nginx')
        except Exception:
            # A reboot during staging may have left nginx unable to start.
            run('nginx', '-t', '-q')
            run('systemctl', 'start', 'nginx')
            active('nginx')
        else:
            reload_nginx()

    for name, (old, new) in state['files'].items():
        if old != new and attempt(name, undo_file, name, old, new) and name == 'site':
            attempt('nginx', restore_nginx)
    for key, (old, new) in state['params'].items():
        if old != new:
            attempt(key, undo_parameter, key, old, new)
    # Retry activation even after interruption between the file restore and restart.
    if 'bridge' not in errors and attempt('unit', check_unit, state['de']):
        attempt('restart', restart)
    need(not errors, 'WSS_RESTORE_INCOMPLETE ' + ' '.join(errors))
