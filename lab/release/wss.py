"""Use the real rollout protocol and relay files in the release namespace pair."""
import asyncio
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import time

role, directory, scenario = sys.argv[1:4]
root = Path(directory)
de = role == 'de'
assert os.getenv('RUNNER_TEMP') and role in ('ru', 'de')
assert os.stat('/proc/self/ns/net').st_ino != os.stat('/proc/1/ns/net').st_ino
os.umask(0o077)


def launch():
    # Do not raise host-wide rmem_max on a shared runner. Only in this
    # disposable namespace, allow an individual socket to exceed that cap.
    class LabSocket(socket.socket):
        def setsockopt(self, level, option, *args):
            super().setsockopt(level, option, *args)
            if (level == socket.SOL_SOCKET and option == socket.SO_RCVBUF
                    and self.getsockopt(level, option) < args[0] * 2):
                super().setsockopt(level, 33, *args)  # Linux SO_RCVBUFFORCE

    socket.socket = LabSocket
    path = Path(sys.argv[4])
    body = path.read_text().replace('2a14:a084:20ad::2', 'fd12::2')
    body = body.replace('193-233-250-22.sslip.io', 'lab.invalid')
    os.environ['SSL_CERT_FILE'] = str(root / 'cert')
    sys.argv[:] = [str(path), role]
    exec(compile(body, str(path), 'exec'), {'__name__': '__main__', '__file__': str(path)})


if scenario == 'relay':
    launch()
    sys.exit()

assert scenario in ('interrupt', 'reject', 'save')
core = Path(__file__).resolve().parents[2] / 'core-routing'
sys.path.insert(0, str(core))
import link_release
import wss_mtu as m
import wss_rollout as r

p = r.profile
ns = sys.argv[4]
assert ns.startswith('lv' + role) and ns[4:].isdigit()
p.UNIT = 'wss-lab-' + ns + '.service'
rmem = '212992'
nginx = ('nginx', '-p', str(root)+'/', '-c', 'nginx.conf')


def pid():
    return int(m.run('systemctl', 'show', '-p', 'MainPID', '--value', p.UNIT))


def start():
    m.run('systemd-run', '--unit='+p.UNIT, '--collect', '--service-type=exec',
          '--setenv=RUNNER_TEMP='+os.environ['RUNNER_TEMP'],
          '-p', 'NetworkNamespacePath=/run/netns/'+ns, '-p', 'RuntimeMaxSec=200',
          '-p', 'Restart=always', '-p', 'RestartSec=2', '-p', 'TimeoutStopSec=10',
          sys.executable, '-IB', str(Path(__file__).resolve()), role, directory, 'relay', str(p.BRIDGE))
    time.sleep(.4)
    assert pid() > 1


def run(*cmd):
    global rmem
    if cmd[0] == 'systemctl' and cmd[-1] == p.UNIT:
        return m.run(*cmd)
    if cmd[:2] == ('systemctl', 'is-active'):
        assert cmd[2] == 'nginx'
        os.kill(int((root / 'nginx.pid').read_text()), 0)
        return 'active'
    if cmd == ('systemctl', 'reload', 'nginx'):
        return m.run(*nginx, '-s', 'reload')
    if cmd[0] == 'systemctl' and 'MainPID' in cmd:
        assert cmd[-1] == 'nginx'
        return (root / 'nginx.pid').read_text().strip()
    if cmd == ('sysctl', '-n', 'net.core.rmem_max'):
        return rmem
    if cmd[:2] == ('sysctl', '-w') and cmd[2].startswith('net.core.rmem_max='):
        rmem = cmd[2].split('=')[1]
        return cmd[2]
    if cmd[0] == 'nginx':
        return m.run(*nginx, *cmd[1:])
    if cmd[0] == 'sysctl':
        assert cmd[2].split('=')[0] == 'net.ipv4.tcp_wmem'
    else:
        assert cmd[0] in ('wg', 'ss', 'ip', 'ps'), cmd
    return m.run(*cmd)


async def connected():
    for _ in range(60):
        if de:
            sp.run(['ping', '-6', '-c', '1', '-W', '1', m.RU], stdout=sp.DEVNULL, timeout=3)
        try:
            r.check_link(de)
            if de:
                await m.socks()
            return
        except (RuntimeError, OSError, EOFError):
            await asyncio.sleep(.2)
    raise AssertionError('WG relay did not recover')


async def ready():
    while m.RU not in m.run('ss', '-Hln6t', 'sport = :11089'):
        await asyncio.sleep(.1)
    (root / 'listening').touch()


async def wait_for(mark):
    async with asyncio.timeout(30):
        while not (root / mark).exists():
            await asyncio.sleep(.1)


async def exercise():
    await connected()
    if de:
        await wait_for('listening')
    else:
        notifier = asyncio.create_task(ready())
    old_site = p.SITE.read_bytes()
    old_relay = p.BRIDGE.read_bytes()
    old_tcp = run('sysctl', '-n', 'net.ipv4.tcp_wmem').split()
    original = pid()
    measure = r.probe.measure
    accept = r.probe.accept
    calls = 0

    async def probe(label):
        nonlocal calls
        calls += 1
        if calls == 2 and scenario == 'interrupt':
            raise RuntimeError('LAB_INTERRUPTED')
        return await measure(label)

    def verdict(before, after):
        print('OBSERVED_ACCEPT', accept(before, after))
        return scenario == 'save'  # Exercise both paths independently of VM speed.

    r.probe.measure = probe
    r.probe.accept = verdict
    try:
        await (r.client() if de else r.server())
    except (RuntimeError, EOFError, ConnectionError) as err:
        if scenario == 'save':
            raise
        if de:
            assert calls == 2
            expected = 'LAB_INTERRUPTED' if scenario == 'interrupt' else 'WSS_INSUFFICIENT_GAIN_OR_HIGH_RTT'
            assert expected in str(err), err
        print('EXPECTED_ABORT', role, scenario, type(err).__name__)
    else:
        assert scenario == 'save'
        assert p.BRIDGE.read_bytes() != old_relay and rmem == '1048576'
        assert int(run('sysctl', '-n', 'net.ipv4.tcp_wmem').split()[-1]) >= 16777216
        if not de:
            assert b'proxy_buffer_size 64k;' in p.SITE.read_bytes()
        (root / (role+'-saved')).touch()
        await wait_for('ru-saved' if de else 'de-saved')
        r.restore(de)
    if not de:
        await notifier
    assert pid() != original
    assert p.BRIDGE.read_bytes() == old_relay
    if not de:
        assert p.SITE.read_bytes() == old_site
    assert not p.DROP.exists() and rmem == '212992'
    assert run('sysctl', '-n', 'net.ipv4.tcp_wmem').split() == old_tcp
    (root / (role+'-restored')).touch()
    await wait_for('ru-restored' if de else 'de-restored')
    await connected()
    (root / (role+'-healthy')).touch()
    await wait_for('ru-healthy' if de else 'de-healthy')
    print('WSS_RESTORED_HEALTHY', role, scenario)


with tempfile.TemporaryDirectory(dir=root) as scratch:
    folder = Path(scratch)
    p.BRIDGE = folder / 'relay.py'
    p.SITE = root / 'nginx.conf'
    p.DROP = folder / 'sysctl.conf'
    p.run = run
    p.check_unit = lambda side: None
    m.services = lambda side: pid()
    r.STATE = folder / 'state'
    r.arm = r.disarm = lambda side, token: None
    body = (core / 'ru6-ws.py').read_bytes()
    p.BRIDGE.write_bytes(link_release.bridge(body) if de else body)
    p.BRIDGE.chmod(0o755)
    try:
        start()
        asyncio.run(exercise())
    except BaseException:
        sp.run(['journalctl', '-u', p.UNIT, '-n', '30', '--no-pager'])
        raise
    finally:
        sp.run(['systemctl', 'stop', p.UNIT], timeout=20)
