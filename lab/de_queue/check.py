"""Run only on an ephemeral runner in an isolated network namespace."""
import sys
import json
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'core-routing'))
import de_queue as q

dev = 'net0'
assert not json.loads(q.run('ip','-j','route','show','default'))
assert not any(p.exists() for p in (q.STATE, q.BIN, q.UNIT))
q.run('ip','link','add',dev,'numtxqueues','2','type','veth','peer','name','testpeer')
q.run('ip','link','set',dev,'up')
q.run('ip','link','set','testpeer','up')
q.run('ip','route','add','default','dev',dev)
def rejected(fn):
    try:
        fn()
    except RuntimeError as err:
        assert str(err).startswith('CHECK_DE_WAN'), err
    else:
        raise AssertionError('unsafe WAN accepted')


# Real veth named net0 must be refused. Model a native guest NIC only for
# link classification. Route lookup and subsequent tc operations stay real.
rejected(q.nic)
for name in ('net0', 'ens3', 'eth0', 'wan0'):
    native = dict(ifname=name, link_type='ether', flags=['UP', 'LOWER_UP'])
    q.ethernet(name, native)
    for fields in [dict(master='docker0'), dict(link_type='none'), dict(flags=[]),
                   *(dict(linkinfo=dict(info_kind=k)) for k in
                     ('bridge','wireguard','tun','veth','vxlan','vlan','macvlan','dummy'))]:
        rejected(lambda: q.ethernet(name, dict(native, **fields)))
print('WAN_GUARDS_OK')
original = q.ethernet
def guest(name, row):
    assert name == dev and row['linkinfo']['info_kind'] == 'veth'
    original(name, dict(row, linkinfo={}))
q.ethernet = guest
assert q.nic() == dev


def tc(args):
    q.run('tc',*args.replace('DEV', dev).split())


def classes():
    lines = q.run('tc','class','show','dev',dev).splitlines()
    line, = [l for l in lines if l.startswith('class htb 1:1 ')]
    print(line)
    return line.split('rate ', 1)[1]


def install():
    q.deploy(['check'])
    q.deploy(['apply'])
    assert q.STATE.exists() and q.installed()
    assert q.run('systemctl','is-enabled',q.UNIT.name) == 'enabled'
    q.deploy(['apply'])


def remove():
    q.deploy(['rollback'])
    assert not q.STATE.exists() and not q.installed()


tc('qdisc replace dev DEV root handle 1: htb default 1')
tc('class add dev DEV parent 1: classid 1:1 htb rate 25gbit ceil 25gbit quantum 65536')
tc('qdisc replace dev DEV parent 1:1 handle 10: pfifo limit 256')
print(q.queues(dev))
before = classes()
install()
print(q.queues(dev))
assert classes() == before and any(x['kind']=='fq_codel' for x in q.queues(dev))
remove()
assert classes() == before and q.plan(q.queues(dev))[0]['args'] == ['pfifo','limit','256']
print('HTB_RESTORED')

tc('qdisc replace dev DEV root handle 20: fq limit 3000')
q.deploy(['apply'])
assert not q.installed() and not q.STATE.exists()
print('CUSTOM_PRESERVED')

# veth defaults to noqueue. Model a NIC's implicit FQ handle for selection only.
def implicit(rows):
    return [dict(x, handle='0:') if x['kind']=='fq' else x for x in rows]


plan = q.plan
for mq in (False, True):
    if mq:
        tc('qdisc replace dev DEV root handle 6: mq')
        for i in [1,2]:
            tc(f'qdisc replace dev DEV parent 6:{i} handle 3{i}: fq')
    else:
        tc('qdisc replace dev DEV root handle 30: fq')
    print(q.queues(dev))
    with patch.object(q, 'plan', lambda rows: plan(implicit(rows))):
        install()
        assert sum(x['kind']=='fq_codel' for x in q.queues(dev)) == (2 if mq else 1)
        remove()
        assert sum(x['kind']=='fq' for x in q.queues(dev)) == (2 if mq else 1)
    print('FQ_RESTORED', mq)

with patch.object(q, 'plan', lambda rows: plan(implicit(rows))):
    install()
    tc('qdisc replace dev DEV parent 6:1 handle 99: fq limit 1000')
    try:
        q.restore()
    except RuntimeError as err:
        assert str(err) == 'LATER_CHANGE_PRESERVED'
    else:
        raise AssertionError('custom queue overwritten')
    assert any(x['handle']=='99:' for x in q.queues(dev))
    q.uninstall()
print('DE_QUEUE_OK')
