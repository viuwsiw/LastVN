"""Ubuntu release tests. Never change host services, configs or traffic control."""
import json
import os
import socket
import time
from contextlib import ExitStack
from pathlib import Path
import runpy
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/'qos'),str(ROOT/'database/vpn')]
import release as r
import hq
import patch as dbpatch

CFG = json.loads((ROOT/'qos/policy.json').read_text())
REF = (ROOT/'lastos-limits.py').read_text()


def historic(version,name):
    return sp.check_output(['git','show',version+':'+name],cwd=ROOT)


class Upgrade(unittest.TestCase):
    def test_patches(self):
        for version in ('15b2463','fb0a3b5'):
            src = dbpatch.pg('lastos-limits',historic(version,'lastos-limits.py').decode())
            new = r.meter_source(src,REF)
            for anchor in ('vpn.boot(db)','vpn.drain(','vpn_outbox','with vpn.control()'):
                self.assertEqual(new.count(anchor),src.count(anchor))
            self.assertIn('await listen_meter(',new)
            with self.assertRaises(r.Stop):
                r.meter_source(src.replace('self.connections.add(task)','pass'),REF)
        for version in ('fb0a3b5','e9bec3a'):
            self.assertIn(r.digest(historic(version,'qos/hq.py')),r.KNOWN)

    def test_config(self):
        for k,v in (('shared',False),('pool',2000),('priority_accounts',['x'])):
            with self.assertRaises(r.Stop):
                r.policy(dict(CFG,**{k:v}))
        cfg = r.policy(CFG)
        hq.validate(cfg,list(range(16100,16132)))
        self.assertEqual(cfg['target_mbps'],2000)


class Transaction(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        state = Path(tmp.name)
        files = tuple(state/p.name for p in r.FILES)
        self.old = [b'old-'+f.name.encode() for f in files]
        self.new = [b'new-'+f.name.encode() for f in files]
        for p,b in zip(files,self.old):
            r.write(p,b)
        self.files = files
        for key,value in dict(STATE=state,FILES=files,read=Path.read_bytes).items():
            self.enterContext(patch.object(r,key,value))
        self.run = self.enterContext(patch.object(r,'run',return_value='[{"root":true,"kind":"noqueue"}]'))
        self.enterContext(patch.object(r,'preflight',return_value=(self.old,self.new)))
        self.enterContext(patch.object(r,'wait_healthy',return_value=(1,2)))
        self.health = self.enterContext(patch.object(r,'health',return_value=(1,2)))
        self.enterContext(patch.object(r,'verify_live'))
        self.enterContext(patch.object(r.time,'sleep'))

    def test_guard_launch_failure(self):
        self.run.side_effect = OSError()
        with self.assertRaises(OSError):
            r.deploy('apply')
        self.assertIsNone(r.manifest())
        self.assertEqual(r.current(),r.hashes(self.old))

    def test_crash_and_stale_timer(self):
        meta = r.prepare(self.old,self.new)
        r.write(self.files[0],self.new[0])
        r.deploy('_guard','stale')
        self.assertEqual(r.manifest()['phase'],'pending')
        r.deploy('_guard',meta['id'])
        self.assertEqual(r.current(),r.hashes(self.old))
        self.assertEqual(r.manifest()['phase'],'rolled_back')

    def test_pid_change(self):
        self.health.return_value = (2,3)
        with self.assertRaisesRegex(r.Stop,'SERVICE_RESTARTED'):
            r.deploy('apply')
        self.assertEqual(r.current(),r.hashes(self.old))
        self.assertEqual(r.manifest()['phase'],'rolled_back')

    def test_commit_rollback(self):
        r.deploy('apply')
        self.assertEqual(r.manifest()['phase'],'active')
        self.run.reset_mock()
        r.deploy('apply')
        r.deploy('_guard',r.manifest()['id'])
        self.run.assert_not_called()
        self.assertEqual(r.current(),r.hashes(self.new))
        r.write(self.files[0],b'drift')
        with self.assertRaisesRegex(r.Stop,'DRIFT'):
            r.deploy('rollback')
        r.write(self.files[0],self.new[0])
        r.deploy('rollback')
        self.assertEqual(r.current(),r.hashes(self.old))


def check_listeners(users):
    # Called only by probe() after it verifies an isolated loopback namespace.
    original = r.run
    def commands(*args,**kwargs):
        if args[0]=='systemctl':
            return 'active' if args[1]=='is-active' else '42'
        return original(*args,**kwargs)

    with ExitStack() as stack:
        for port in users+[16099]:
            stack.enter_context(socket.create_server(('127.0.0.1',port)))
        r.READY = hq.STATE/'ready'
        r.READY.touch()
        r.SOCKET = hq.STATE/'control.sock'
        sock = stack.enter_context(socket.socket(socket.AF_UNIX))
        sock.bind(str(r.SOCKET))
        with patch.object(r,'run',commands):
            assert r.health(True)==('42','42')
            os.utime(hq.STATE/'lastvn.prom',(1,1))
            try:
                r.health(True)
            except r.Stop as e:
                assert str(e)=='STALE_METRICS'
            else:
                raise AssertionError('stale sample was ignored')


def timer():
    # Real systemd timer. Its only target is a temporary marker file.
    with tempfile.TemporaryDirectory(dir='/run') as work:
        marker = Path(work)/'fired'
        r.run('systemd-run','--unit=lastvn-test-'+Path(work).name,'--on-active=2s',
              '--timer-property=AccuracySec=1s','--collect','/usr/bin/touch',str(marker))
        for _ in range(50):
            if marker.exists():
                print('RELEASE_TIMER_OK')
                return
            time.sleep(.2)
        raise AssertionError('watchdog timer did not run')


def kernel():
    with tempfile.TemporaryDirectory() as work:
        d = Path(work)
        hq.LIMITS = r.LIMITS = d/'limits'
        hq.XRAY = d/'xray'
        clients = [dict(email=str(i),id=str(uuid.uuid4())) for i in range(16)]
        limits = {c['email']:dict(port=16100+i,mbps=0,quota=0) for i,c in enumerate(clients)}
        listeners = [dict(protocol='vless',tag=tag,settings=dict(clients=clients))
                     for tag in ('main','lastvn-tcp','lastvn-tls-ws')]
        compiler = runpy.run_path(str(ROOT/'lastos-limits.py'))['compile_configs']
        hq.XRAY.write_bytes(compiler(dict(inbounds=listeners,outbounds=[]),limits)[0])
        hq.LIMITS.write_text(json.dumps(limits))
        policy = d/'policy'
        policy.write_text(json.dumps(r.policy(CFG)))
        check = r.check_tree
        def verify(users,smart):
            check(users,smart)
            with patch.object(r,'check_tree',check):
                check_listeners(users)
        with patch.object(r,'check_tree',verify):
            r.probe(policy)
        assert hq.roots()[0]['kind']=='noqueue'
        print('RELEASE_KERNEL_OK')


if __name__=='__main__':
    if sys.argv[1:]==['kernel']:
        kernel()
        timer()
    else:
        unittest.main()
