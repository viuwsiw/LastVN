import contextlib
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
import collect as c


class Inventory(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)

    def test_db_readonly(self):
        path=self.root/'accounts.db'
        with contextlib.closing(sqlite3.connect(path)) as db:
            db.executescript('CREATE TABLE users(name); INSERT INTO users VALUES("secret"); CREATE TABLE private_name(key);')
        before=path.read_bytes(),path.stat().st_mtime_ns
        result=c.db_info(path)
        self.assertEqual(result['schema'],['users'])
        self.assertNotIn('secret',str(result))
        self.assertEqual(list(self.root.iterdir()),[path])
        self.assertEqual(before,(path.read_bytes(),path.stat().st_mtime_ns))
        Path(str(path)+'-wal').touch()
        self.assertEqual(c.db_info(path)['schema'],'deferred')

    def test_no_secrets(self):
        p=self.root/'config.json'
        p.write_text(json.dumps(dict(inbounds=[dict(port=2443,protocol='vless',
            settings=dict(clients=[dict(id='secret',email='secret')]),
            streamSettings=dict(security='reality',realitySettings=dict(privateKey='secret')))],
            routing=dict(rules=[dict(domain=['domain:ru','domain:xn--p1ai','full:secret'],outboundTag='ru-v4'),
                                dict(user=['secret'],outboundTag='lastos-limit-secret')]),
            outbounds=[dict(tag='direct',streamSettings=dict(sockopt=dict(happyEyeballs=dict(
                prioritizeIPv6=True,tryDelayMs=200))))])))
        report=c.config(p)
        self.assertNotIn('secret',str(report))
        self.assertTrue(report['rules'][0]['rf'])
        self.assertEqual(report['meter_rules'],1)
        self.assertEqual(report['exits'][0]['race_ms'],200)
        for name,data in [('lastos-limits.json',{'secret':{'mbps':1500}}),
                          ('lastvn-hq.json',{'pool':42,'pir':'secret','other':'secret'})]:
            path=self.root/name
            path.write_text(json.dumps(data))
            self.assertNotIn('secret',str(c.config(path)))

    def test_missing_and_invalid(self):
        p=self.root/'config.json'
        self.assertIsNone(c.config(p))
        p.write_text('broken secret')
        self.assertEqual(c.safe(c.config,p),{'error':'unreadable'})
        q=self.root/'link'
        q.symlink_to(p)
        self.assertIsNone(c.config(q))

    def test_sample(self):
        with patch.object(c,'cpu',side_effect=[{'cpu0':[0]*8},{'cpu0':[10,0,20,50,0,0,5,15]}]):
            self.assertEqual(c.sample(0)['cpu0'],[50,5,15])

    def test_proc(self):
        with patch.object(c,'read',return_value='header\n0: 0100007F:3EE4 0:0 0A\n1: 0100007F:1234 0:0 01\n'):
            self.assertEqual(c.listeners()['tcp/local/meters'],1)
            self.assertNotIn('4660',str(c.listeners()))

    def test_no_external_commands_required(self):
        with patch.object(c,'command',return_value=None),patch.object(c,'CONFIG',()),patch.object(c,'sample',return_value={}):
            d=c.collect('LAB')
            with contextlib.redirect_stdout(io.StringIO()) as out:
                c.summary(d)
            self.assertIn('END_LASTVN_A',out.getvalue())
            self.assertIsNone(d['routes']['-6'])
            self.assertIsNone(d['interrupts'] if 'interrupts' in d else None)
