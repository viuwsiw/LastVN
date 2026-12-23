"""Install only on the migrated German host. No Xray or token changes."""

import http.client
import socket
import json
import os
import re
import shutil
import subprocess as sp
import sys
import time
from pathlib import Path

HERE=Path(__file__).resolve().parent
APP=Path('/opt/lastvn-portal')
BACK=Path('/root/lastvn-portal-backup')
SUB=Path('/usr/local/sbin/lastos-subscriptions')
NG=Path('/etc/nginx/conf.d')
UNITS=Path('/etc/systemd/system')
SERVICES=['lastvn-data.service','lastvn-portal.service']
HOST='92-243-74-67.sslip.io'
API=(HERE/"store/shop.nginx").read_text()+"""
    location = /account/ {
        access_log off;
        client_max_body_size 4k;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header Origin $http_origin;
        proxy_read_timeout 35s;
        proxy_pass http://unix:/run/lastvn-portal/http.sock:;
    }
    location = / {
        root /opt/lastvn-portal;
        try_files /index.html =404;
        default_type text/html;
        charset utf-8;
        add_header Cache-Control "no-store" always;
        add_header Referrer-Policy no-referrer always;
        add_header X-Frame-Options DENY always;
        add_header Content-Security-Policy "default-src 'none'; img-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; font-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" always;
    }
    location = /favicon.ico {
        root /opt/lastvn-portal;
        try_files /favicon.ico =404;
        default_type image/x-icon;
        add_header Cache-Control "public, max-age=86400";
    }
"""


def nginx(text):
    if len(re.findall(r"(?m)^\s*server\s*\{",text))!=1 or 'location = /account/' in text:
        raise ValueError('Unexpected server block')
    text,n=re.subn(r'(?m)^\s*location\s+=\s*/\s*\{[^{}]*\}',lambda _:API,text)
    if n==0 and text.count('    location / {')==1:
        return text.replace('    location / {',API+'    location / {')
    if n!=1:
        raise ValueError('Cannot identify nginx root')
    return text


def subscription_js():
    script = '\n'.join((HERE / name).read_text() for name in ('qr.js', 'personal.js', 'guide.js'))
    import base64
    wallpaper = (HERE / 'wallpaper.js').read_text().replace(
        'WALLPAPER_DATA', base64.b64encode((HERE / 'glass.webp').read_bytes()).decode())
    return script + """
;(()=>{
 const canvas=document.createElement('canvas');
 canvas.id='graphite';
 canvas.setAttribute('aria-hidden','true');
 document.body.prepend(canvas);
""" + wallpaper + "})();"


def renderer():
    def assets(*files):
        return '\n'.join((HERE/name).read_text() for name in files)
    return ('# LastVN interactive renderer\n'
            + 'PORTAL_GUIDE = '+repr(assets('guide.html'))+'\n'
            + 'PORTAL_CSS = '+repr(assets('surface.css','subscription.css'))+'\n'
            + 'PORTAL_JS = '+repr(subscription_js())+'\n'
            + assets('card.py')+'\n\n')


def links(text):
    source = (HERE.parent/'lastos-subscriptions.py').read_text()
    helper = source[source.index('def portal_links('):source.index('def app_metadata(')]
    if text.count('def portal_links(')==1 and '*portal_links(notice),' in text:
        start=text.index('def portal_links(')
        end=text.index('def app_metadata(',start)
        if text[start:end].count('def portal_links(')!=1 or '\ndef ' in text[start:end]:
            raise ValueError('Unknown profile metadata')
        return text[:start]+helper+text[end:]
    old = '("announce", "base64:" + base64.b64encode(notice[:200].encode()).decode("ascii")),'
    if text.count(old)!=1 or text.count('def app_metadata(')!=1:
        raise ValueError('Unknown subscription metadata')
    return text.replace(old,'*portal_links(notice),').replace('def app_metadata(',helper+'def app_metadata(')


def upgrade(text):
    if text.count('def classic_card(')!=1 or text.count('def card(')!=1 or text.count('def account_for(')!=1:
        raise ValueError('Unknown portal version')
    start = text.index('# LastVN interactive renderer') if '# LastVN interactive renderer' in text else text.index('def card(')
    end = text.index('def account_for(',start)
    if 'return classic_card(' not in text[start:end] or 'def ' in text[start:end].split('def card(',1)[1]:
        raise ValueError('Unexpected local modifications')
    result=text[:start]+renderer()+text[end:]
    result=links(result)
    compile(result,str(SUB),'exec')
    return result


def patch(text):
    if text.count('def card(')!=1 or 'def classic_card(' in text or 'def account_for(' not in text:
        raise ValueError('Unsupported subscription renderer')
    result=text.replace('def card(','def classic_card(',1).replace('def account_for(',
        renderer()+'def account_for(',1)
    result=links(result)
    compile(result,str(SUB),'exec')
    return result


def run(*args):
    sp.run(args,check=True)


def save(path,text):
    tmp=path.with_name('.'+path.name+'.portal-new')
    shutil.copy2(path,tmp)
    tmp.write_text(text)
    tmp.replace(path)


def rollback():
    for path in json.loads((BACK/'files.json').read_text()):
        save(Path(path),(BACK/Path(path).name).read_text())
    run('nginx','-t')
    run('systemctl','reload','nginx')
    run('systemctl','restart','lastvn-subscription')
    sp.run(['systemctl','disable','--now',*SERVICES])
    for unit in SERVICES:
        (UNITS/unit).unlink(missing_ok=True)
    run('systemctl','daemon-reload')
    if APP.exists():
        APP.rename(BACK/'application')
    BACK.rename(BACK.with_name('lastvn-portal-rollback-'+str(time.time_ns())))
    print('PORTAL_ROLLED_BACK')


def check_profiles(*, sample=False):
    snapshot=json.loads(Path('/run/lastvn-data/accounts.json').read_text())
    checked=0
    for item in snapshot.values():
        if not item['active']:
            continue
        for suffix,accept in [('', 'text/html'),('?format=profile','text/plain')]:
            client=http.client.HTTPConnection('localhost')
            try:
                client.sock=socket.socket(socket.AF_UNIX)
                client.sock.settimeout(8)
                client.sock.connect('/run/lastvn-subscription/http.sock')
                client.request('GET','/sub/'+item['token']+suffix,headers={'Accept':accept})
                response=client.getresponse()
                body=response.read()
                if sample and not suffix and b'data-ui="glass-subscription"' not in body:
                    raise RuntimeError("Unexpected subscription UI")
                if sample and suffix and not response.getheader("Content-Type","").startswith("text/plain"):
                    raise RuntimeError("Unexpected profile type")
                if suffix and not sample:
                    import base64
                    notice=base64.b64decode(response.getheader('announce','').removeprefix('base64:'))
                    for key in ('support-url','profile-web-page-url'):
                        url=response.getheader(key)
                        if url!='https://lastvn.ru/' or url.encode() not in notice or b'sslip.io' in notice:
                            raise RuntimeError('Missing subscription website')
                if not suffix and (b'href="https://92-243-74-67.sslip.io/"' in body or b'href="https://lastvn.ru/"' not in body):
                    raise RuntimeError('Unexpected subscription homepage')
                if response.status!=200 or not body or (not suffix and 'Моя подписка'.encode() not in body):
                    raise RuntimeError('Subscription check failed')
            finally:
                client.close()
        checked+=1
        if sample: break
    print('PORTAL_PROFILES_OK' if checked else 'NO_ACTIVE_PROFILES',checked)


def install():
    if APP.exists() or BACK.exists() or any((UNITS/s).exists() for s in SERVICES):
        sys.exit('Portal or backup already exists. Inspect before reinstalling.')
    cfg=Path('/etc/lastvn-mail/smtp.json')
    if not cfg.is_file():
        sys.exit('YANDEX_SMTP_CONFIG_MISSING')
    smtp=json.loads(cfg.read_text())
    if not smtp.get('mail') or not smtp.get('password'):
        sys.exit('YANDEX_SMTP_CONFIG_MISSING')
    ws=NG/'lastvn-ws.conf'
    local=NG/'lastvn-selfsteal.conf'
    if '19443' not in ws.read_text() or HOST not in ws.read_text():
        sys.exit('Unexpected subscription host')
    changes={SUB:patch(SUB.read_text()),ws:nginx(ws.read_text())}
    if local.exists():
        changes[local]=nginx(local.read_text())
    run('nginx','-t')
    if sp.run(['id','-u','lastvn-portal'],capture_output=True).returncode:
        run('useradd','--system','--user-group','--no-create-home','--shell','/usr/sbin/nologin','lastvn-portal')
    BACK.mkdir(mode=0o700)
    for path in changes:
        shutil.copy2(path,BACK/path.name)
    (BACK/'files.json').write_text(json.dumps(list(map(str,changes))))
    try:
        APP.mkdir()
        APP.chmod(0o755)
        import geo_data, auth_box
        geo_data.install(APP)
        (APP/'store').mkdir(mode=0o755)
        (APP/'store').chmod(0o755)
        for part in ('__init__.py','pg.py','records.py','offer.txt','consent.txt','shop.nginx'):
            run('install','-m','644',str(HERE/'store'/part),str(APP/'store'/part))
        run('install','-m','644',str(HERE/'store/shop.html'),str(APP/'shop.html'))
        for file in ('portal.py','network_quality.py','invitations.py','session_risk.py','telegram_login.py','visits.py','auth_box.py','postbox.py','delivery.py','mail_layout.py','health.py','telegram_bot.py','live_admin.py','domain_stats.py','bot_approval.py','manager.py','monitor.py','vpn_sessions.py','sync.py','policy.html','favicon.ico','index.html','install.py'):
            run('install','-m','644',str(HERE/file),str(APP/file))
        for unit in SERVICES:
            run('install','-m','644',str(HERE/unit),str(UNITS/unit))
        run('systemctl','daemon-reload')
        run('systemctl','enable','--now',*SERVICES)
        for _ in range(60):
            if Path('/run/lastvn-data/accounts.json').is_file() and Path('/run/lastvn-portal/http.sock').is_socket():
                break
            time.sleep(.25)
        else:
            raise RuntimeError('Portal services did not start')
        for path,text in changes.items():
            save(path,text)
        run('nginx','-t')
        run('systemctl','restart','lastvn-subscription')
        run('systemctl','reload','nginx')
        time.sleep(2)
        for unit in SERVICES+['lastvn-subscription']:
            run('systemctl','is-active','--quiet',unit)
        for port in ([19443,9443] if local.exists() else [19443]):
            def request(*args):
                return sp.check_output(['curl','-fsS','--noproxy','*','--max-time','8',
                    '--resolve',f'{HOST}:{port}:127.0.0.1',*args])
            base=f'https://{HOST}:{port}'
            if b'id="enter"' not in request(base+'/'):
                raise RuntimeError('Unexpected landing')
            reply=request('-H','Origin: https://'+HOST,'-H','Content-Type: application/json',
                          '-d','{"op":"me"}',base+'/account/')
            if json.loads(reply)['screen']!='login':
                raise RuntimeError('Unexpected API result')
        check_profiles()
        probe=sp.run(['curl','-fs','--noproxy','*','--max-time','6','--resolve',
                      HOST+':443:127.0.0.1','https://'+HOST+'/'],capture_output=True)
        bare=probe.returncode==0 and b'id="enter"' in probe.stdout
        print('LOCAL_443_OK' if bare else 'LOCAL_443_UNVERIFIED')
        print('DE_PORTAL_OK', 'https://'+HOST+('/' if bare else ':19443/'))
    except BaseException:
        rollback()
        raise


if __name__=='__main__':
    if os.geteuid()!=0 or not Path('/etc/lastvn-central-de').exists():
        sys.exit('Run on DE as root')
    if sys.argv[1:]==['rollback']:
        rollback()
    elif not sys.argv[1:]:
        install()
