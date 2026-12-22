import json
import runpy
import unittest
import uuid
from pathlib import Path
import hq
import performance as perf
import tempfile
from unittest.mock import patch


class Mapping(unittest.TestCase):
    def setUp(self):
        compiler = runpy.run_path(str(Path(__file__).resolve().parents[1]/'lastos-limits.py'))['compile_configs']
        clients = [{'email':str(i),'id':str(uuid.uuid4())} for i in range(8)]
        self.limits = {c['email']:{'port':16100+i} for i,c in enumerate(clients)}
        listeners = [dict(protocol='vless',tag=tag,settings=dict(clients=clients))
                     for tag in ('main','lastvn-tcp','lastvn-tls-ws')]
        self.x = json.loads(compiler(dict(inbounds=listeners,outbounds=[]), self.limits)[0])

    def broken(self):
        for node,port,net in zip(self.x['inbounds'],(443,2443,16201),('xhttp','raw','ws')):
            node.update(port=port,listen='127.0.0.1',streamSettings=dict(network=net))
        self.x['inbounds'][-1]['tag']='old-ws'
        self.x['outbounds'].append(dict(tag='block',protocol='blackhole'))
        self.x['routing']['rules'].append(dict(outboundTag='block',ip=['geoip:private']))

    def test_recompile_keeps_managed_alias(self):
        self.broken()
        compiler = runpy.run_path(str(Path(__file__).resolve().parents[1]/'lastos-limits.py'))['compile_configs']
        cfg = json.loads(compiler(self.x,self.limits)[0])
        self.assertEqual(hq.accounts(cfg,self.limits),list(range(16100,16108)))
        cfg['inbounds'][-1]['listen']='0.0.0.0'
        cfg = json.loads(compiler(cfg,self.limits)[0])
        self.assertNotIn('old-ws',cfg['routing']['rules'][0]['inboundTag'])

    def test_fill_only_missing(self):
        self.broken()
        self.limits['0']['blocked']=True
        with self.assertRaisesRegex(ValueError,'Missing VLESS'):
            hq.accounts(self.x,self.limits)
        out=self.x['outbounds'][1]
        out['settings']={'vnext':[out['settings']]}
        self.assertEqual(perf.missing_routes(self.x,self.limits),['16201']*7)
        self.assertEqual(hq.accounts(self.x,self.limits),list(range(16101,16108)))
        self.assertEqual(perf.missing_routes(self.x,self.limits),[])
        self.assertEqual(self.x['routing']['rules'][8]['outboundTag'],'block')

    def test_refuse_wrong_port_and_preserve_custom_policy(self):
        self.broken()
        self.x['outbounds'][0]['settings']['port']=16199
        self.assertRaises(RuntimeError,perf.missing_routes,self.x,self.limits)
        self.x['outbounds'][0]['settings']['port']=16100
        self.x['routing']['rules'].append(dict(inboundTag=['old-ws'],outboundTag='direct'))
        self.assertEqual(perf.missing_routes(self.x,self.limits),[])

    def snapshot(self):
        compiler = runpy.run_path(str(Path(__file__).resolve().parents[1]/'lastos-limits.py'))['compile_configs']
        key = self.x['outbounds'][0]['settings']['id']
        _, gateway, _ = compiler(json.loads(json.dumps(self.x)), self.limits, key)
        return ('2', gateway, set(range(16100,16108)))

    def test_restore_absent_and_stale(self):
        self.broken()
        snap = self.snapshot()
        self.x['outbounds'].pop(1)
        self.x['outbounds'][0]['settings']['port']=16199
        self.x['outbounds'].insert(0,dict(protocol='freedom',tag='direct'))
        perf.missing_routes(self.x,self.limits,snap,legacy=True)
        self.assertIn('vnext',self.x['outbounds'][-1]['settings'])
        self.assertEqual(hq.accounts(self.x,self.limits),list(range(16100,16108)))
        self.assertEqual(perf.missing_routes(self.x,self.limits,snap),[])

    def test_no_listener_no_repair(self):
        self.broken()
        snap=self.snapshot()
        snap[2].remove(16100)
        self.x['outbounds'].pop(0)
        with self.assertRaisesRegex(RuntimeError,'METER_PORT_NOT_OWNED'):
            perf.missing_routes(self.x,self.limits,snap)

    def test_no_custom_replacement(self):
        self.broken()
        snap=self.snapshot()
        self.x['outbounds'][0]['settings'].update(port=16150,id='custom')
        self.x['outbounds'].insert(0,dict(protocol='freedom',tag='direct'))
        with self.assertRaisesRegex(RuntimeError,'METER_CUSTOM_OUTBOUND'):
            perf.missing_routes(self.x,self.limits,snap)

    def test_audit_no_writes(self):
        import contextlib, io
        self.broken()
        snap=self.snapshot()
        self.x['outbounds'].pop(1)
        old=json.dumps(self.x).encode()
        perf.missing_routes(self.x,self.limits,snap)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            cfg=root/'config.json'
            limits=root/'limits'
            limits.write_text(json.dumps(self.limits))
            (root/'hq.py').write_text('')
            folder=root/'lastvn-routes-abc'
            folder.mkdir(mode=0o700)
            (folder/'config.json').write_bytes(old)
            for data,label in [(old,'ALREADY_ORIGINAL'),(json.dumps(self.x).encode(),'FORMAT_ONLY'),
                               (json.dumps(dict(self.x,log={})).encode(),'REPLAY_DIFF=other')]:
                cfg.write_bytes(data)
                output=io.StringIO()
                with patch.multiple(perf,HQ=root,BACK=root/'backup',XRAY=cfg,LIMITS=limits), \
                        patch.object(perf,'meter_snapshot',return_value=snap),patch.object(perf.sp,'run') as proc, \
                        contextlib.redirect_stdout(output):
                    proc.return_value.stdout='active'
                    perf.audit_routes()
                    self.assertTrue(all(c.args[0][:2]==['systemctl','is-active'] for c in proc.call_args_list))
                self.assertIn('xray (LastVN Direct)',output.getvalue())
                self.assertNotIn('lastvn-direct',output.getvalue())
                self.assertIn(label,output.getvalue())
                self.assertNotIn(self.x['inbounds'][0]['settings']['clients'][0]['id'],output.getvalue())
                self.assertEqual(cfg.read_bytes(),data)
                self.assertEqual((folder/'config.json').read_bytes(),old)

    def test_exact_restore_and_drift(self):
        self.broken()
        snap = self.snapshot()
        self.x['outbounds'].pop(1)
        old = json.dumps(self.x).encode()
        perf.missing_routes(self.x,self.limits,snap)
        current = (json.dumps(self.x,indent=2)+'\n').encode()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            folder=root/'lastvn-routes-abc'
            folder.mkdir(mode=0o700)
            (folder/'config.json').write_bytes(old)
            self.assertEqual(perf.original_routes(root,current,self.limits,snap,False),old)
            with self.assertRaisesRegex(RuntimeError,'NO_UNIQUE'):
                perf.original_routes(root,current+b' ',self.limits,snap,False)
            cfg=root/'config.json'
            cfg.write_bytes(current)
            limits=root/'limits'
            limits.write_text(json.dumps(self.limits))
            (root/'hq.py').write_text('')
            with patch.multiple(perf,HQ=root,BACK=root/'backup',XRAY=cfg,LIMITS=limits,
                                UNIT=root/'unit'),patch.object(perf,'meter_snapshot',return_value=snap), \
                    patch.object(perf.sp,'run') as proc,patch.object(perf,'system') as ctl, \
                    patch.object(perf,'start_previous') as resume, patch.object(perf.time,'sleep'):
                proc.return_value.returncode=1
                self.assertRaisesRegex(RuntimeError,'ORIGINAL_CONFIG_REJECTED',perf.undo_routes)
                ctl.assert_not_called()
                proc.return_value.returncode=0
                ctl.side_effect=[None,None,RuntimeError('failed'),None,None]
                self.assertRaisesRegex(RuntimeError,'failed',perf.undo_routes)
                self.assertEqual(cfg.read_bytes(),current)
                resume.assert_called_once()
                ctl.side_effect=None
                perf.undo_routes()
                self.assertEqual(cfg.read_bytes(),old)

    def test_xray_failure_restores_config(self):
        self.broken()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            back=root/'backup'
            back.mkdir()
            metrics=root/'metrics.py'
            metrics.write_bytes(b'old')
            (back/'metrics.py').write_bytes(b'old')
            (back/'files.json').write_text(json.dumps({str(metrics):[perf.digest(b'old'),'new']}))
            cfg=root/'config.json'
            old=json.dumps(self.x)
            cfg.write_text(old)
            limits=root/'limits'
            limits.write_text(json.dumps(self.limits))
            (root/'hq.py').write_text('')
            with patch.object(perf,'meter_snapshot',return_value=('2',b'',set(range(16100,16108)))), \
                    patch.multiple(perf,HQ=root,BACK=back,METRICS=metrics,XRAY=cfg,LIMITS=limits,
                                UNIT=root/'unit',PROFILE=root/'profile'), patch.object(perf,'system') as ctl, \
                    patch.object(perf,'check_candidate'),patch.object(perf,'preflight'):
                ctl.side_effect=[None,None,RuntimeError('restart failed'),None,None]
                self.assertRaisesRegex(RuntimeError,'restart failed',perf.routes)
                self.assertEqual(cfg.read_text(),old)
                self.assertTrue(back.exists())
                self.assertEqual(ctl.call_args_list[-1].args,('restart','xray'))

    def device(self):
        item = dict(protocol='vless', tag='device-qos-18443', port=18443,
                    streamSettings=dict(network='xhttp', security='reality'),
                    settings=dict(clients=[dict(email='device-qos-iphone', id=str(uuid.uuid4()))]))
        self.x['inbounds'].insert(0,item)
        return item

    def test_legacy_device(self):
        self.device()
        excluded = []
        self.assertEqual(hq.accounts(self.x,self.limits,excluded),list(range(16100,16108)))
        self.assertEqual(excluded,[18443])

    def test_mixed_device(self):
        clients = self.x['inbounds'][0]['settings']['clients']
        item = self.device()
        item['settings']['clients'] = clients + item['settings']['clients']
        for order in (self.x['inbounds'], list(reversed(self.x['inbounds']))):
            excluded = []
            self.assertEqual(hq.accounts(dict(self.x, inbounds=order), self.limits, excluded),
                             list(range(16100,16108)))
            self.assertEqual(excluded, [18443])

    def test_wrong_device_copy(self):
        self.device()['settings']['clients'].append(dict(email='0', id=str(uuid.uuid4())))
        self.assertRaisesRegex(ValueError,'Unverified',hq.accounts,self.x,self.limits)

    def test_extra_unknown_device(self):
        self.device()['settings']['clients'].append(dict(email='other', id=str(uuid.uuid4())))
        self.assertRaises(ValueError,hq.accounts,self.x,self.limits)

    def test_unknown_user(self):
        self.device()['tag'] = 'ordinary'
        with self.assertRaisesRegex(ValueError,'Missing LastOS account'):
            hq.accounts(self.x,self.limits)

    def test_shared_id(self):
        key = self.x['inbounds'][0]['settings']['clients'][0]['id']
        self.device()['settings']['clients'][0]['id'] = key
        self.assertRaises(ValueError,hq.accounts,self.x,self.limits)

    def test_only_legacy(self):
        self.x['inbounds'] = [self.device()]
        self.assertRaises(ValueError,hq.accounts,self.x,{})

    def test_merge(self):
        self.assertEqual(hq.accounts(self.x,self.limits),list(range(16100,16108)))

    def test_collision(self):
        self.limits['0']['port'] = 16101
        self.assertRaises(ValueError,hq.accounts,self.x,self.limits)

    def test_uuid(self):
        clients = self.x['inbounds'][0]['settings']['clients']
        clients[1]['id'] = clients[0]['id']
        self.assertRaises(ValueError,hq.accounts,self.x,self.limits)

    def test_bypass(self):
        self.x['routing']['rules'].insert(0,dict(outboundTag='direct'))
        self.assertRaises(ValueError,hq.accounts,self.x,self.limits)

    def test_release(self):
        import metrics
        cfg = json.loads(Path(__file__).with_name('policy.json').read_text())
        calls, ceilings = [], {}
        def step(prev, up, down):
            data = {'time':prev['time']+3}
            for p in (16100,16101):
                for d, speed in enumerate((up,down)):
                    k = f'ab00:{hq.leaf(p,d):x}'
                    data[k] = prev.get(k,0)+speed*375000
            metrics.balance(cfg,[16100,16101],prev,data,hq.leaf,
                            lambda *args: calls.append(args),ceilings)
            return data
        prev = step(step({'time':0},0,0),5900,5900)
        self.assertEqual(len(calls),4)
        self.assertEqual(set(ceilings.values()),{6210})
        step(prev,0,5900)
        self.assertEqual(len(calls),8)
        self.assertEqual(set(ceilings.values()),{24000})

    def test_budget(self):
        cfg = json.loads(Path(__file__).with_name('policy.json').read_text())
        hq.validate(cfg,range(8))
        for change in (dict(cir=2000),dict(pir=25000),dict(interval=0)):
            self.assertRaises(ValueError,hq.validate,cfg | change,range(8))


if __name__ == '__main__':
    unittest.main()
