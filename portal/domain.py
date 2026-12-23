"""One-time transition of the existing LastVN portal to lastvn.ru."""
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import time

DOMAIN='lastvn.ru'
OLD='92-243-74-67.sslip.io'
APP=Path('/opt/lastvn-domain')
SITE=Path('/etc/nginx/conf.d/lastvn-ws.conf')
NEW=SITE.with_name('lastvn-domain.conf')
FRONT=Path('/etc/lastvn-front/front.cfg')
CERT=Path('/etc/letsencrypt/live/lastvn-ru')
ROOT=Path('/var/www/lastvn-acme')
SERVICE=Path('/etc/systemd/system/lastvn-domain.service')
TIMER=SERVICE.with_suffix('.timer')
MARK='# LastVN managed domain'
REDIRECT='    location = / { return 308 https://lastvn.ru/$is_args$args; }'
HTTP=MARK+'''
server {
    listen 80;
    listen [::]:80;
    server_name lastvn.ru;
    server_tokens off;
    access_log off;
    location ^~ /.well-known/acme-challenge/ { root /var/www/lastvn-acme; }
    location / { return 404; }
}
'''
TLS='''
server {
    listen 127.0.0.1:29444 ssl proxy_protocol;
    server_name lastvn.ru;
    server_tokens off;
    access_log off;
    ssl_certificate /etc/letsencrypt/live/lastvn-ru/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/lastvn-ru/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    if ($host != lastvn.ru) { return 404; }
''' + Path(__file__).with_name('network-test.nginx').read_text() + '''    location = /account/ {
        if ($http_origin != "https://lastvn.ru") { return 403; }
        client_max_body_size 4k;
        proxy_set_header X-Real-IP $proxy_protocol_addr;
        # Only the exact public origin above can reach the legacy API.
        proxy_set_header Origin https://92-243-74-67.sslip.io;
        proxy_read_timeout 35s;
        proxy_pass http://unix:/run/lastvn-portal/http.sock:;
    }
    location = /politics { return 308 https://lastvn.ru/policy; }
    location = /policy/ { return 308 https://lastvn.ru/policy; }
    location = /policy {
        root /opt/lastvn-portal;
        try_files /policy.html =404;
        default_type text/html;
        charset utf-8;
        add_header Content-Security-Policy "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'" always;
        add_header X-Content-Type-Options nosniff always;
        add_header Referrer-Policy no-referrer always;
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
    location / { return 404; }
}
'''


def front(text):
    if MARK in text:
        return text
    anchor='    default_backend existing'
    if text.count(anchor)!=1 or OLD not in text or DOMAIN in text:
        raise ValueError('Unknown LastVN front')
    return text.replace(anchor,'    use_backend lastvn_ru if { req.ssl_sni -i lastvn.ru }\n'+anchor)+'''
# LastVN managed domain
backend lastvn_ru
    server web 127.0.0.1:29444 send-proxy-v2
'''


def redirect(text):
    if REDIRECT in text:
        return text
    pattern=r'(?m)^[ \t]*location\s+=\s+/\s*\{[^{}]*\}'
    found=re.findall(pattern,text)
    if len(found)!=1 or '/opt/lastvn-portal' not in found[0] or OLD not in text or '/sub/' not in text:
        raise ValueError('Unexpected portal root')
    return re.sub(pattern,lambda _:REDIRECT,text)


def run(*args):
    sp.run(args,check=True,timeout=240)


def write(path,text,mode=0o644):
    with tempfile.NamedTemporaryFile(mode='w',dir=path.parent,delete=False) as f:
        f.write(text)
        os.fchmod(f.fileno(),mode)
    os.replace(f.name,path)


def dns():
    try:
        values={x[4][0] for x in socket.getaddrinfo(DOMAIN,443,type=socket.SOCK_STREAM)}
    except socket.gaierror:
        return False
    return values == {'83.141.87.71'} or ('92.243.74.67' in values and values <= {'92.243.74.67','2a0b:4140:4009::2'})


def reload_nginx():
    run('nginx','-t')
    run('systemctl','reload','nginx')
    time.sleep(1)


def probe():
    opts=['curl','-fsS','--noproxy','*','--max-time','8','--resolve','lastvn.ru:443:127.0.0.1']
    home=sp.check_output(opts+['https://lastvn.ru/'])
    if b'id="enter"' not in home:
        raise RuntimeError('Portal check failed')
    result=sp.check_output(opts+['-H','Origin: https://lastvn.ru','-H','Content-Type: application/json',
                               '-d','{"op":"me"}','https://lastvn.ru/account/'])
    if json.loads(result).get('screen')!='login':
        raise RuntimeError('Account check failed')


def activate():
    if not dns():
        print('WAIT_DNS lastvn.ru A 83.141.87.71',flush=True)
        return
    if NEW.exists() and not NEW.read_text().startswith(MARK):
        raise SystemExit('Existing nginx domain configuration')
    original={path:path.read_text() if path.exists() else None for path in (SITE,FRONT,NEW)}
    target=redirect(original[SITE])
    cfg=front(original[FRONT])
    write(APP/'check.cfg',cfg)
    run('/usr/sbin/haproxy','-c','-f',APP/'check.cfg')
    backup=Path(tempfile.mkdtemp(prefix='lastvn-domain-',dir='/root'))
    for path,text in original.items():
        if text is not None:
            shutil.copy2(path,backup/path.name)
    print('Backup',backup,flush=True)
    changed=False
    try:
        if not NEW.exists():
            ROOT.mkdir(mode=0o755,parents=True,exist_ok=True)
            write(NEW,HTTP)
            reload_nginx()
        run('certbot','certonly','--webroot','-w',ROOT,'-d',DOMAIN,'--cert-name','lastvn-ru',
            '--keep-until-expiring','--non-interactive','--agree-tos','--register-unsafely-without-email')
        if not (CERT/'fullchain.pem').exists():
            raise RuntimeError('Missing certificate')
        hook=Path('/etc/letsencrypt/renewal-hooks/deploy/lastvn-ru')
        hook.parent.mkdir(parents=True,exist_ok=True)
        write(hook,'#!/bin/sh\n[ "$RENEWED_LINEAGE" = /etc/letsencrypt/live/lastvn-ru ] || exit 0\nnginx -t && systemctl reload nginx\n',0o755)
        write(NEW,HTTP+TLS)
        reload_nginx()
        if original[FRONT]!=cfg:
            write(FRONT,cfg)
            changed=True
            run('systemctl','restart','lastvn-front')
            time.sleep(2)
        probe()
        write(NEW,HTTP.replace('location / { return 404; }',
              'location = / { return 308 https://lastvn.ru/$is_args$args; }\n    location / { return 404; }')+TLS)
        write(SITE,target,0o600)
        reload_nginx()
        probe()
        for port in (443,19443):
            check=sp.check_output(['curl','--noproxy','*','-sS','--max-time','8','--resolve',
                f'{OLD}:{port}:127.0.0.1','-o','/dev/null','-w','%{http_code} %{redirect_url}',f'https://{OLD}:{port}/'])
            if check!=b'308 https://lastvn.ru/':
                raise RuntimeError('Redirect check failed')
    except BaseException:
        for path,text in original.items():
            if text is None:
                path.unlink(missing_ok=True)
            else:
                write(path,text,0o600 if path==SITE else 0o644)
        reload_nginx()
        if changed:
            run('systemctl','restart','lastvn-front')
        print('DOMAIN_ROLLBACK_OK')
        raise
    print('LASTVN_DOMAIN_OK https://lastvn.ru/',flush=True)


def main():
    if os.geteuid() or not Path('/etc/lastvn-central-de').is_file():
        sys.exit('DE root required')
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if sys.argv[1:]==['wait']:
            if not dns():
                print('WAIT_DNS')
                return
            # Stop the DNS timer before contacting the CA to avoid repeated failed validations.
            run('systemctl','disable','--now',TIMER.name)
            activate()
            return
        for service in ('nginx','lastvn-front','lastvn-portal'):
            run('systemctl','is-active',service)
        if not shutil.which('certbot'):
            sys.exit('Install certbot first')
        redirect(SITE.read_text())
        front(FRONT.read_text())
        APP.mkdir(exist_ok=True,mode=0o700)
        write(APP/'domain.py',Path(__file__).read_text(),0o600)
        write(SERVICE,'[Unit]\nDescription=LastVN domain activation\nAfter=network-online.target nginx.service lastvn-front.service\n[Service]\nType=oneshot\nTimeoutStartSec=10min\nExecStart=/usr/bin/python3 -IB /opt/lastvn-domain/domain.py wait\n')
        write(TIMER,'[Unit]\nDescription=Wait for LastVN DNS\n[Timer]\nOnActiveSec=5min\nOnUnitInactiveSec=5min\n[Install]\nWantedBy=timers.target\n')
        run('systemctl','daemon-reload')
        if dns():
            run('systemctl','disable','--now',TIMER.name)
            activate()
        else:
            run('systemctl','enable','--now',TIMER.name)
            print('WAIT_DNS lastvn.ru · retry every 5 minutes')


if __name__=='__main__':
    main()
