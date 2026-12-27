"""Exercise the actual pair protocol with disposable configuration files."""
import asyncio
import os
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'core-routing'))
import wss_mtu as m

role, folder, pid, action = sys.argv[1:]
de = role == 'de'
m.CONF = Path(folder) / (role+'.conf')
m.BACK = Path(folder) / (role+'.bak')
m.services = lambda side: int(pid)
os.umask(0o077)


async def socks():
    async def greet(r, w):
        await m.expect(r, b'\x05\x01\x00')
        w.write(b'\x05\x00')
        await w.drain()
        w.close()
    async with await asyncio.start_server(greet, m.RU, 11086) as server:
        await server.serve_forever()


if action == 'socks':
    asyncio.run(socks())
    sys.exit()

if action == 'retire':
    import retire_nl as n
    n.BACK = Path(folder) / 'nl.bak'
    live = n.peers()
    peer = live[n.GERMANY]
else:
    peer = m.run('wg', 'show', m.IFACE, 'peers')
original = f"""[Interface]
Address = {m.DE if de else m.RU}/128
ListenPort = 51877
MTU = 1280
PostUp = iptables -w -I INPUT ! -i lo -p udp --dport 51877 -j DROP
PostUp = ip6tables -w -I INPUT ! -i lo -p udp --dport 51877 -j DROP
[Peer]
PublicKey = {peer}
AllowedIPs = {m.RU if de else m.DE}/128
"""
if de:
    original += 'Endpoint = 127.0.0.1:51878\n'
original = original.encode()

if action == 'retire':
    nl = live[n.NL]
    block = f'[Peer]\nPublicKey = {nl}\nAllowedIPs = {n.NL}\n'.encode()
    before = original.replace(b'[Peer]', block + b'[Peer]')
    assert n.clean(original + block, peer) == (original, nl)
    for bad in (before + block, before.replace(nl.encode(), peer.encode()),
                before.replace(n.NL.encode(), b'fd42:4c56:72::4/128'),
                before.replace(n.NL.encode(), n.NL.encode() + b', ::/0')):
        try:
            n.clean(bad, peer)
        except RuntimeError:
            pass
        else:
            raise AssertionError('unsafe NL removal accepted')
    m.CONF.write_bytes(before)
    n.retire('check')
    assert n.peers() == live and n.route() and not n.BACK.exists()
    real = m.inspect_link
    m.inspect_link = lambda de: None
    try:
        n.retire('apply')
    except RuntimeError as err:
        assert str(err) == 'DE_LINK_CHANGED'
    else:
        raise AssertionError('missing failure')
    m.inspect_link = real
    assert n.peers() == live and n.route() and m.private(m.CONF) == before
    n.retire('apply')
    n.retire('apply')
    assert m.private(m.CONF) == original and m.preflight(False)
    n.retire('rollback')
    assert n.peers() == live and n.route() and m.private(m.CONF) == before
    n.retire('apply')
    n.BACK.unlink()
    for disk_only in (True, False):
        if disk_only:
            m.CONF.write_bytes(before)
        else:
            m.run('wg', 'set', m.IFACE, 'peer', nl, 'allowed-ips', n.NL)
        n.retire('apply')
        assert n.peers() == {n.GERMANY: peer} and m.private(m.CONF) == original
        n.retire('rollback')
        assert (n.NL in n.peers()) != disk_only
        assert m.private(m.CONF) == (before if disk_only else original)
        n.retire('apply')
        n.BACK.unlink()
    print('NL_RETIRE_ROLLBACK_OK')
    sys.exit()

if action == 'rollback':
    m.rollback(de)
    assert m.mtu() == m.OLD and m.private(m.CONF) == original
    m.rollback(de)
    sys.exit()

if action == 'reject':
    m.CONF.write_bytes(original)
    for bad in (original + b'[Peer]\n', original + b'Endpoint = 192.0.2.1:51877\n',
                original.replace(b'PostUp', b'#'), original.replace(b'1280', b'1450')):
        try:
            m.candidate(bad, de, peer)
        except RuntimeError:
            pass
        else:
            raise AssertionError('unsafe config accepted')
    assert not m.accept([100, 100], [150, 70])
    assert not m.accept([100, 100], [101, 101])
    assert m.accept([100, 100], [150, 130])

plan = m.preflight(de)
assert plan
real_accept = m.accept
def verdict(before, after):
    print('MEASURED_ACCEPT', real_accept(before, after))
    return action == 'save'  # Exercise BOTH branches independent of runner speed.
m.accept = verdict
try:
    asyncio.run(m.execute(m.client if de else m.server, plan))
except (RuntimeError, EOFError) as err:
    if action != 'reject':
        raise
    if de:
        assert 'INSUFFICIENT_GAIN' in str(err)
    print('REJECT_ROLLBACK', role)
else:
    assert action == 'save'
if action == 'reject':
    assert m.mtu() == m.OLD and m.private(m.CONF) == original
else:
    assert m.preflight(de) is None and m.private(m.BACK) == original
    installed = m.private(m.CONF)
    m.CONF.write_bytes(installed + b'# later change\n')
    try:
        m.rollback(de)
    except RuntimeError as err:
        assert 'LATER_CHANGE' in str(err)
    else:
        raise AssertionError('later edit overwritten')
    m.CONF.write_bytes(installed)
