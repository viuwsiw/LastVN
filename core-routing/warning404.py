"""DE-only warning page and visible-domain policy for the metered gateway."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
NG = Path('/etc/nginx/conf.d')
GW = Path('/etc/lastos-limits-egress.json')
BACK = Path('/root/lastvn-warning404-v1')
TAG = 'lastvn-warning404'
DEST = '127.0.0.1:29445'
URL = 'https://lastvn.ru/warning404'
WORDS = ('torrent', 'торрент', 'тор', 'tor', 'наркотики', 'narcs', 'drugs',
         'всу', 'вс рф', 'зсу', 'поддержать всу', 'контракт сво')
DOMAINS = ('1wxefr.top', '1win.com', 'rutracker.org', 'rutracker.net', 'rutracker.nl', 'rutor.info',
           'rutor.is', 'nnmclub.to', 'thepiratebay.org', '1337x.to', 'torproject.org')


def extra_domains():
    names = ['domain:' + host for host in DOMAINS]
    names += ['regexp:(?i)(1win|1xbet|1xslots|casino|kazino|rutracker|nnmclub)',
              'regexp:(?i)(^|[.-])(rutor|rutracker|bet365|joycasino)([.-]|$)',
              'regexp:(?i)(narco|narko)[-]?(shop|store|market|mart)']
    for label in ('казино','наркошоп','наркомагазин','нарко-магазин','нарко-шоп','торренты'):
        names.append('regexp:(?i)(^|[.])' + label.encode('idna').decode() + '([.]|$)')
    return names


def patterns():
    # DNS names can carry a phrase as one label or several, never with spaces.
    labels = set()
    for word in WORDS:
        for sep in ('-', '.', ''):
            host = word.replace(' ', sep)
            labels.add(host)
            labels.add(host.encode('idna').decode('ascii'))
    literal = '|'.join(sorted(x.replace('.', r'\.') for x in labels))
    return ['regexp:(?i)(^|[.-])(' + literal + ')([.-]|$)',
            'regexp:(?i)(torrent|торрент|наркотики|narcs|drugs)']


def tracker_domains():
    # Exact announce hosts, not the unrelated services on their parent domains.
    hosts = """
        tracker.opentrackr.org tracker.opentrackr.com open.demonii.com
        open.stealth.si open.tracker.cl tracker.dler.org tracker.dler.com
        tracker2.dler.org tracker.renfei.net tracker.gmi.gd tracker.peerfect.org
        tracker.gbitt.info tracker-udp.gbitt.info tracker.playground.ru
        tracker.nyaa.net tracker.cn.nyaa.net tracker.nyaa.vc retracker01-msk-virt.corbina.net
        tracker.filemail.com tracker.dhitechnical.com tracker.bittor.pw
        tracker.theoks.net tracker.qu.ax tracker.pmman.tech
        tracker.skynetcloud.site tracker.ilibr.org tracker.t-rb.org
        tracker.zhuqiy.com tracker.23794.top tracker.7471.top
        tracker.foreverpirates.co tracker.mywaifu.best tracker.bluefrog.pw
        tracker.kagami.blog tracker.ixuexi.click tracker.nekomi.cn tracker.zum.bi
        retracker.lanta-net.ru retracker.netbynet.ru retracker.krs-ix.ru
        retracker.spark-rostov.ru retracker.akado-ural.ru bt-tracker.gamexp.ru
    """
    sites = """
        kinozal.tv kinozal.me kinozal.ws kinozal.guru animelayer.ru
        metal-tracker.com audionews.ru audionews.org hdtracker.ru mmatracker.ru
        bitru.org rustorka.com uniondht.org tapochek.net seedpeer.net
        1337x.st 1337x.is 1337x.ws 1337x.eu 1337x.to x1337x.cc
        thepiratebay.org thepiratebay.se piratebay.org nyaa.si yts.mx
    """
    return (['full:'+host for host in hosts.split()] +
            ['domain:'+site for site in sites.split()] +
            ['regexp:(?i)(torrent|торрент|ru[-_]?tracker|nnm[-_]?club|thepiratebay)',
             'regexp:(?i)(^|[.-])(rutor|rutracker|rutorg|rutrack|bttracker|1337x)([.-]|$)'])


def mirror_domains():
    # Keep random-looking mirror names explicit. 1w* and 1x* are not brand identifiers.
    mirrors = """
        1wxefr.top 1wxblh.life 1wxscr.com 1wxur.com 1wxvxh.life 1wxxlb.com 1wxynt.life
        1wbhgn.top 1wemoi.top 1wjpja.top 1wkhwv.top 1wroha.top 1wsfcw.top
        1wwblr.top 1wyxec.top 1wzoyn.top 1wbhdb.life
        1wcihy.life 1wcpdd.life 1wggvh.life 1whlvb.com 1wkihr.life 1wkzlg.com
        1wlvkt.life 1wmeoz.life 1wodrp.life 1wojab.life 1woygk.life 1woyjr.life
        1wpgjk.com 1wpnrf.com 1wqdrs.life 1wqkor.com 1wqppo.life 1wqtvn.life
        1wrjbd.com 1wrlst.com 1wrncf.com 1wrrph.life 1wrurq.com 1wsbiy.com
        1wsdqk.com 1wskut.com 1wtbla.life 1wtklr.life 1wuafz.life 1wulcq.life
        1wuuus.life 1wvivv.com 1wvqzl.com 1wvuft.life 1wwnvv.life 1wwuwf.life
        1wytgq.life 1wzaig.com 1wzciw.life 1wzzmv.life
    """
    return ['domain:'+d for d in mirrors.split()] + [
        'regexp:(?i)1-?w-?i-?n',
        'regexp:(?i)1-?x-?(b-?e-?t|slots|lite|casino|stavka)',
        'regexp:(?i)(^|[.-])(one-?win|one-?x-?bet)([.-]|$)',
    ]


WEB_HOSTS = (
    'утцзащитник.рф', 'доброволец-центр.рф',
    'служи-на-контракте.рф', 'контракт48.рф', 'защитник59.рф', 'службаконтракты.рф',
    'svo-mil.ru', 'contract163.ru', 'kontrakt-ekb.ru', 'contract.gosuslugi.ru',
    'gov.ua', 'ab3.army', 'lobbyx.army', 'azov.org.ua', 'azov.army',
)


UA_ZONES = ('domain:ua', 'domain:xn--j1amh')  # .ua and .укр


def gateway(body, *, legacy=False, version2=False, version3=False, version4=False, version5=False):
    cfg = json.loads(body)
    rules = cfg['routing']['rules']
    outs = cfg['outbounds']
    if [o.get('protocol') for o in outs if o.get('tag') == 'block'] != ['blackhole']:
        raise ValueError('Expected block outbound')
    if not any(r.get('outboundTag') == 'ru-v4' and 'domain:ru' in r.get('domain', []) for r in rules):
        raise ValueError('Unknown gateway')
    old_out = dict(tag=TAG, protocol='freedom', settings=dict(redirect=DEST))
    # Xray applies freedom finalRules to the redirected endpoint. Restrict
    # this dedicated outbound to exactly the local HTTP warning listener.
    final = [dict(action='allow', network='tcp', ip=['127.0.0.1/32'], port=DEST.split(':')[1]),
             dict(action='block', ip=['0.0.0.0/0','::/0'])]
    out = old_out if legacy or version2 else dict(old_out,settings=dict(redirect=DEST,finalRules=final))
    previous = [dict(type='field', domain=patterns(), network=network, port=port, outboundTag=tag)
                for network, port, tag in [('tcp', '80', TAG), ('tcp,udp', '443', 'block')]]
    names = patterns() + extra_domains()
    prior = [dict(rule, domain=names) for rule in previous]
    pair = previous if legacy else prior
    v4 = v5 = None
    if not (legacy or version2 or version3):
        expanded = list(dict.fromkeys(names + tracker_domains() + mirror_domains()))
        pair = [dict(rule, domain=expanded) for rule in previous]
        # TCP port 80 above still redirects. UDP announces and non-web tracker
        # ports must not fall through to the normal RU or DE exits.
        pair.append(dict(type='field', domain=tracker_domains(), network='tcp,udp', outboundTag='block'))
        v4 = pair
        if not version4:
            web = expanded + ['domain:' + host.encode('idna').decode('ascii') for host in WEB_HOSTS]
            v5 = [dict(rule, domain=web) for rule in previous] + [v4[2]]
            pair = v5
            if not version5:
                # The redirect remains first, followed by 443 and all other ports.
                pair = [dict(rule, domain=[*rule['domain'], *UA_ZONES]) for rule in v5]
    # Preserve portal pins and existing safety guards ahead of the first ordinary exit.
    i = next(i for i,r in enumerate(rules) if r.get('outboundTag') in ('direct','ru-v4',TAG))
    matches = [o for o in outs if o.get('tag') == TAG]
    if matches or any(r.get('outboundTag') == TAG for r in rules):
        if matches not in ([out],[old_out]) or sum(r.get('outboundTag') == TAG for r in rules) != 1:
            raise ValueError('Conflicting warning outbound')
        if rules[i:i+len(pair)] == pair and matches == [out]:
            return body
        if rules[i:i+3] in (v4, v5):
            count = 3
        elif rules[i:i+2] in (previous, prior):
            count = 2
        else:
            raise ValueError('Conflicting warning route')
        outs[outs.index(matches[0])] = out
        rules[i:i+count] = pair
    else:
        rules[i:i] = pair
        outs.append(out)
    return (json.dumps(cfg, ensure_ascii=False, indent=2)+'\n').encode()


def website(body, listener, *, legacy=False):
    html = (HERE.parent/'portal/warning404.html').read_text(encoding='utf-8')
    if any(c in html for c in ("'", '$', '\\')) or len(html.encode()) > 3600:
        raise ValueError('Page cannot be embedded in nginx')
    location = """    location = /warning404 {
        default_type text/html;
        charset utf-8;
        access_log off;
        add_header Cache-Control no-store always;
        add_header X-Robots-Tag "noindex, nofollow, noarchive" always;
        add_header Referrer-Policy no-referrer always;
        add_header Content-Security-Policy "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'" always;
        return 200 '%s';
    }
""" % html
    server = """
server {
    listen %s;
    server_name _;
    access_log off;
    error_log /dev/null crit;
    add_header Cache-Control no-store always;
    add_header Referrer-Policy no-referrer always;
    return 303 %s;
}
""" % (DEST, URL) if listener else ''
    text = body.decode()
    http_redirect = '    location = /warning404 { return 303 ' + URL + '; }\n'
    if not legacy:
        # Standard managed plaintext vhost. Never touch the ACME challenge.
        def patch_http(match):
            block = match.group()
            if (not re.search(r'(?m)^\s*listen\s+(?:[^;\s]+:)?80\s*;', block)
                    or not re.search(r'(?m)^\s*server_name\s+lastvn\.ru\s*;', block)
                    or http_redirect in block):
                return block
            if '/warning404' in block:
                raise ValueError('Custom HTTP warning route')
            marker = re.search(r'(?m)^[ \t]*location\s', block)
            if not marker:
                return block
            return block[:marker.start()]+http_redirect+block[marker.start():]
        text = re.sub(r'(?ms)^[ \t]*server\s*\{.*?(?=^[ \t]*server\s*\{|\Z)',patch_http,text)
    anchors = []
    for server_block in re.finditer(r'(?ms)^[ \t]*server\s*\{.*?(?=^[ \t]*server\s*\{|\Z)',text):
        block = server_block.group()
        if not re.search(r'(?m)^\s*server_name\s+lastvn\.ru\s*;', block):
            continue
        for route in re.finditer(r'(?m)^[ \t]*location\s*=\s*/(?:vpn)?\s*\{([^{}]*)\}', block):
            if (re.search(r'\broot\s+/opt/lastvn-portal\s*;',route[1]) and
                    re.search(r'\btry_files\s+/index\.html\s+=404\s*;',route[1])):
                anchors.append(server_block.start()+route.start())
    if len(anchors) != 1:
        raise ValueError('Unknown LastVN host')
    offset = anchors[0]
    if '/warning404' in text.replace(http_redirect,'') or DEST in text:
        if text[:offset].endswith(location) and text.endswith(server):
            return text.encode()
        raise ValueError('Conflicting nginx configuration')
    return (text[:offset]+location+text[offset:]+server).encode()


def plan(files, *, legacy=False, version2=False, version3=False, version4=False, version5=False):
    hosts = [p for p in files if p != GW]
    if not hosts:
        raise ValueError('LastVN nginx host not found')
    return {**{p:website(files[p], i == 0, legacy=legacy) for i,p in enumerate(hosts)},
            GW:gateway(files[GW], legacy=legacy, version2=version2, version3=version3,
                       version4=version4, version5=version5)}


def run(*cmd):
    subprocess.run(cmd, check=True, timeout=60, stdout=subprocess.DEVNULL)


def check_fragment():
    sample = b'''server {
    listen 127.0.0.1:29444;
    server_name lastvn.ru;
    location = / { root /opt/lastvn-portal; try_files /index.html =404; }
}
'''
    with tempfile.TemporaryDirectory() as tmp:
        conf = Path(tmp)/'nginx.conf'
        conf.write_bytes(b'events {}\nhttp {\n'+website(sample, True)+b'\n}\n')
        run('nginx','-t','-q','-c',str(conf))


def install(action):
    import de_dual as de
    from portal_alt import validate
    from split_policy import safe_input
    hosts = [NG/n for n in ('lastvn-domain.conf','lastvn-domain-direct.conf') if (NG/n).exists()]
    paths = hosts+[GW]
    for p in paths:
        safe_input(p)
    before = {p:p.read_bytes() for p in paths}
    os.environ['XRAY_LOCATION_ASSET'] = '/usr/local/share/xray'
    if b'ext:lastvn-phishing.dat:PHISHING' in before[GW]:
        if action == 'rollback':
            raise ValueError('Run phishing.py rollback before removing warning404')
        from phishing import unfiltered
        before[GW] = unfiltered(before[GW])
        if plan(before) != before:
            raise ValueError('Roll back phishing.py before upgrading warning404')
        validate(GW, GW.read_bytes())
        print('UNCHANGED (phishing active)')
        return
    if BACK.is_symlink() or (BACK.exists() and (BACK.stat().st_uid or BACK.stat().st_mode & 0o077)):
        raise ValueError('Unsafe backup')
    if action == 'rollback' and not BACK.exists():
        raise ValueError('No warning404 snapshot')
    original = None
    if BACK.exists():
        for p in paths:
            safe_input(BACK/p.name)
        original = {p:(BACK/p.name).read_bytes() for p in paths}
        if not any(before == plan(original, **mode) for mode in
                   ({}, dict(version5=True), dict(version4=True), dict(version3=True),
                    dict(version2=True), dict(legacy=True))):
            raise ValueError('Configuration changed since installation')
    after = original if action == 'rollback' else plan(before)
    validate(GW, after[GW])
    run('nginx','-t','-q')
    if action != 'rollback':
        check_fragment()
    if not de.ready(GW):
        raise RuntimeError('Gateway unavailable')
    if before == after:
        print('UNCHANGED')
        return
    if action != 'rollback':
        if original is None:
            if any(before[p] == after[p] for p in paths):
                raise ValueError('Partial installation without snapshot')
            if subprocess.check_output(['ss','-Hlt','sport = :29445']).strip():
                raise ValueError('Port 29445 in use')
        else:
            probe()
        if action == 'check':
            print('CHECK_OK')
            return
    if action == 'apply' and original is None:
        with tempfile.TemporaryDirectory(dir=BACK.parent) as tmp:
            for p,b in before.items():
                (Path(tmp)/p.name).write_bytes(b)
            Path(tmp).rename(BACK)
    written = []
    try:
        for p in paths:
            if p.read_bytes() != before[p]:
                raise ValueError('Concurrent update')
            if before[p] == after[p]:
                continue
            de.atomic(p, after[p])
            written.append(p)
        if any(p.read_bytes() != after[p] for p in paths):
            raise ValueError('Concurrent update')
        if any(p in written for p in hosts):
            run('nginx','-t','-q')
            run('systemctl','reload','nginx')
        if action == 'apply':
            probe()
        de.restart([GW])
        if action == 'apply':
            from warning_check import verify_gateway
            verify_gateway(json.loads(after[GW]))
    except BaseException:
        for p in reversed(written):
            if p.read_bytes() == after[p]:
                de.atomic(p, before[p])
        if written:
            run('nginx','-t','-q')
            run('systemctl','reload','nginx')
            if GW in written:
                de.restart([GW])
        if action == 'apply' and original is None and all(p.read_bytes()==before[p] for p in paths):
            BACK.rename(str(BACK)+'.failed-'+os.urandom(5).hex())
        raise
    if action == 'rollback':
        BACK.rename(str(BACK)+'.restored-'+os.urandom(5).hex())
    print(action, 'OK')


def probe():
    import http.client
    import time
    for _ in range(10):
        conn = http.client.HTTPConnection(DEST, timeout=2)
        try:
            conn.request('GET','/test',headers={'Host':'torrent.example'})
            response = conn.getresponse()
            if response.status == 303 and response.getheader('Location') == URL:
                return
        except OSError:
            pass
        finally:
            conn.close()
        time.sleep(.25)
    raise RuntimeError('Redirect unavailable')


if __name__ == '__main__':
    import fcntl
    parser = argparse.ArgumentParser()
    parser.add_argument('action',choices=['check','apply','rollback'])
    args = parser.parse_args()
    if os.geteuid():
        sys.exit('DE root required')
    os.umask(0o077)
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
        install(args.action)
