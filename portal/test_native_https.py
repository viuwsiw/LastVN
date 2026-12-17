import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import native_https as n
import domain
import login_fix
import cutover


def hosts():
    internal = cutover.canonical(login_fix.callback(login_fix.guard(domain.TLS)))
    direct = domain.TLS.replace('127.0.0.1:29444 ssl proxy_protocol','19443 ssl http2').replace(
        '$proxy_protocol_addr','$remote_addr')
    direct = login_fix.subscription_location(cutover.canonical(login_fix.guard(direct)))
    return direct,internal


class Split(unittest.TestCase):
    def test_front(self):
        base = domain.front((n.HERE/'front.cfg').read_text())
        for cfg in (base,n.front.render(base,n.front.LUA)):
            new = n.render_ha(n.dedicated.render(cfg))
            self.assertNotIn(n.WEB,new)
            self.assertEqual(new.replace(n.BIND,'    bind [::]:443 v4v6'),cfg)
            self.assertIn('bind [::]:443 v6only',new)
            self.assertRaises(ValueError,n.render_ha,cfg+'# custom')

    def test_nginx(self):
        direct,internal=hosts()
        result=n.render_ng(direct,internal)
        self.assertIn(n.LISTEN[:-1]+' http2;',result)
        self.assertIn('listen 19443 ssl http2;',result)
        self.assertIn('/auth/telegram/callback',result)
        self.assertNotIn('proxy_protocol',result)
        self.assertIn('X-Real-IP $remote_addr;',result)
        self.assertEqual(login_fix.guard(result),result)
        self.assertEqual(login_fix.subscription_location(result),result)
        self.assertRaises(ValueError,n.render_ng,result,internal)
        self.assertRaises(ValueError,n.render_ng,direct.replace('19443','19444'),internal)
        self.assertRaises(ValueError,n.render_ng,internal,internal)

    def test_order(self):
        events=[]
        with patch.object(n.front,'restart',lambda:events.append('ha')),patch.object(
                n,'reload_ng',lambda on:events.append(on)):
            n.switch(True)
            n.switch(False)
        self.assertEqual(events,['ha',True,False,'ha'])

    def test_restore(self):
        with tempfile.TemporaryDirectory() as d:
            ha,ng=Path(d)/'ha',Path(d)/'ng'
            old={ha:'oldha',ng:'oldng'}
            new={ha:'newha',ng:'newng'}
            for p,b in old.items():
                p.write_text(b)
            with (patch.multiple(n,HA=ha,NG=ng),patch.object(n,'nginx_test'),
                  patch.object(n,'switch') as switch,patch.object(n,'verify',side_effect=RuntimeError)):
                self.assertRaises(RuntimeError,n.transaction,old,new,True)
                self.assertEqual([c.args for c in switch.call_args_list],[(True,),(False,)])
                self.assertEqual({p:p.read_text() for p in old},old)
