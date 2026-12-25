import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import split_policy as s
import ru6
import apply


def fixture():
    meter = dict(user=['demo'],outboundTag='lastos-limit-demo')
    guard = s.field('block',ip=['geoip:private'])
    cfg = dict(inbounds=[dict(settings=dict(clients=[dict(id='demo')]))],
               outbounds=[dict(tag='direct',protocol='freedom'),dict(tag='block',protocol='blackhole')],
               routing=dict(rules=[meter,guard,guard]))
    apply.transform(cfg,s.SITES,['92.243.74.67'])
    cfg['outbounds'][-1]['settings'].update(address=s.INNER['ru'],port=s.SOCKS)
    s.de.configure(cfg)
    return s.web.website(s.de.MAIN,json.dumps(cfg).encode())


class Policy(unittest.TestCase):
    def test_gateway_only(self):
        cfg = json.loads(s.transform(s.de.MAIN, fixture()))
        rules = cfg['routing']['rules']
        ru = rules[rules.index(s.WEB_DIRECT)+1]
        ru['domain'] = ['domain:ru', 'domain:operator.example']
        body = json.dumps(cfg).encode()
        updated = s.gateway_domains(s.de.GW, body)
        self.assertEqual(updated, s.gateway_domains(s.de.GW, updated))
        after = json.loads(updated)
        actual = after['routing']['rules'][rules.index(s.WEB_DIRECT)+1]
        self.assertIn('domain:tochka.com', actual['domain'])
        self.assertEqual(actual['domain'][:2], ru['domain'])
        self.assertFalse(set(actual['domain']).intersection(s.DE_NAMES + s.SITES['local']))
        actual['domain'] = ru['domain']
        self.assertEqual(cfg, after)
        with self.assertRaises(ValueError):
            s.gateway_domains(s.de.MAIN, body)
        rules.append(ru)
        with self.assertRaises(ValueError):
            s.gateway_domains(s.de.GW, json.dumps(cfg).encode())

    def test_gateway_install(self):
        cfg = json.loads(s.transform(s.de.MAIN, fixture()))
        rules = cfg['routing']['rules']
        rules[rules.index(s.WEB_DIRECT)+1]['domain'] = ['domain:ru']
        old = json.dumps(cfg).encode()
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            path = root/'egress.json'
            path.write_bytes(old)
            with (patch.object(s.de, 'GW', path), patch.object(s, 'ROOT', root),
                  patch.object(s.web, 'validate'), patch.object(s.de, 'ready', return_value=True),
                  patch.object(s, 'safe_input'), patch.object(s.de, 'restart') as restart,
                  patch.object(s.de, 'atomic', lambda p,b:p.write_bytes(b)),
                  patch.dict(s.os.environ)):
                s.install('de-domains','check')
                self.assertEqual(path.read_bytes(), old)
                s.install('de-domains','apply')
                restart.assert_called_once_with([path])
                self.assertIn(b'domain:tochka.com', path.read_bytes())
                self.assertEqual((root/'lastvn-de-domains-v1'/path.name).read_bytes(), old)
                # Model the root-owned snapshot for unprivileged test runners.
                stat = Path.stat
                def directory_stat(p, **kwargs):
                    st = stat(p, **kwargs)
                    if p == root/'lastvn-de-domains-v1' and (s.os.name == 'nt' or st.st_uid):
                        return s.os.stat_result((0o40700, *st[1:4], 0, *st[5:]))
                    return st
                with patch.object(Path, 'stat', directory_stat):
                    s.install('de-domains','rollback')
                self.assertEqual(path.read_bytes(), old)

    def test_de(self):
        old = fixture()
        new = s.transform(s.de.MAIN,old)
        self.assertEqual(new,s.transform(s.de.MAIN,new))
        a,b = json.loads(old),json.loads(new)
        rules = b['routing'].pop('rules')
        original = a['routing'].pop('rules')
        self.assertEqual(a,b)
        self.assertEqual(rules[:5],original[:5])
        self.assertEqual(rules.count(original[5]),1)
        self.assertLess(rules.index(s.EXPLICIT),rules.index(s.WEB_DIRECT))
        self.assertIn('domain:ru',rules[rules.index(s.WEB_DIRECT)+1]['domain'])
        self.assertLess(rules.index(s.FAKE),rules.index(s.GEO))
        self.assertEqual(rules[-1],s.DENY)

    def test_upgrade_domains(self):
        cfg = json.loads(fixture())
        rules = cfg['routing']['rules']
        ru = rules[rules.index(s.WEB_DIRECT) + 1]
        ru['domain'] = ['domain:ru', 'domain:operator.example']
        body = s.transform(s.de.MAIN, json.dumps(cfg).encode())
        self.assertEqual(body, s.transform(s.de.MAIN, body))
        rules = json.loads(body)['routing']['rules']
        ru = rules[rules.index(s.WEB_DIRECT) + 1]
        self.assertEqual(ru['outboundTag'], 'ru-v4')
        self.assertLess(rules.index(ru), rules.index(s.DOMAIN))
        names = ru['domain']
        self.assertEqual(len(names), len(set(names)))
        self.assertFalse(set(names).intersection(s.DE_NAMES + s.SITES['local']))
        self.assertIn('domain:operator.example', names)
        suffixes = [n[7:] for n in names if n.startswith('domain:')]

        def matches(host):
            return any(host == d or host.endswith('.' + d) for d in suffixes)

        for host in """
            esia.gosuslugi.ru www.nalog.gov.ru lkfl2.nalog.ru kad.arbitr.ru
            my.arbitr.ru ej.sudrf.ru vsrf.ru ksrf.ru mos-gorsud.ru fssp.gov.ru
            sfr.gov.ru rosreestr.gov.ru kremlin.ru xn--80aebkobnwfcnsfk1e0h.xn--p1ai
            emias.info moscowtransport.app magnit.com 5ka.ru perekrestok.ru
            vkusvill.ru kuper.ru samokat.ru delivery-landing.okolo.app fix-price.com
            sberbank.com online.vtb.ru tbank.ru anketa.alfabank.com tochka.com
            delimobil.ru citydrive.ru belkacar.ru drive.yandex.ru citydriveone.onelink.me
            vk.com team.vk.company ok.ru max.ru dzen.ru tamtam.chat
        """.split():
            self.assertTrue(matches(host), host)
        for host in ('other.onelink.me', 'notmagnit.com', 'vk.com.example', 'apple.com', 'youtube.com'):
            self.assertFalse(matches(host), host)

    def test_unknown(self):
        cfg = json.loads(fixture())
        cfg['routing']['rules'].insert(-1,s.field('direct',port='99'))
        with self.assertRaises(ValueError):
            s.transform(s.de.MAIN,json.dumps(cfg).encode())

    def test_ru(self):
        cfg = ru6.fragment('ru',[],{})
        out = cfg['outbounds'][0]['settings']
        self.assertEqual(out['targetStrategy'],'ForceIPv4')
        self.assertIn('::/0',out['finalRules'][0]['ip'])
        old = json.dumps(cfg).replace('ForceIPv4','ForceIPv6v4').encode()
        new = s.transform(s.RU_PATH,old)
        self.assertEqual(new,s.transform(s.RU_PATH,new))
        self.assertEqual(json.loads(new),cfg)

    def test_rollback(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            path = root/'egress.json'
            old = json.dumps(ru6.fragment('ru',[],{})).replace('ForceIPv4','ForceIPv6v4').encode()
            path.write_bytes(old)
            with (patch.object(s,'RU_PATH',path), patch.object(s,'ROOT',root),
                  patch.object(s.web,'validate'), patch.object(s,'health'),
                  patch.object(s,'safe_input'), patch.object(s,'restart',side_effect=[RuntimeError(),None]),
                  patch.object(s.de,'atomic',lambda p,b:p.write_bytes(b))):
                self.assertRaises(RuntimeError,s.install,'ru','apply')
                self.assertEqual(path.read_bytes(),old)
