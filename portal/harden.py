"""LastVN DE. Only edit known locations and the local LastVN config writer."""
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess as sp
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
CONF=Path('/etc/nginx/conf.d')
SITE=CONF/'lastvn-ws.conf'
CLI=Path('/usr/local/sbin/lastvn')
SUB=Path('/usr/local/sbin/lastos-subscriptions')
XR=Path('/usr/local/etc/xray/config.json')
TTL=Path('/etc/lastvn-expiry.json')
MARK='# LastVN subscription guard v1'
ZONE=MARK+'''
limit_req_zone $binary_remote_addr zone=lv_sub_ip:4m rate=10r/s;
limit_req_zone $server_name zone=lv_sub_total:1m rate=60r/s;
limit_conn_zone $server_name zone=lv_sub_conn:1m;
'''
GUARD='''
        access_log off;
        error_log /dev/null;
        server_tokens off;
        limit_req zone=lv_sub_ip burst=40 nodelay;
        limit_req zone=lv_sub_total burst=80 nodelay;
        limit_req_status 429;
        limit_conn lv_sub_conn 32;
        limit_conn_status 429;
        client_max_body_size 4k;
        client_body_timeout 10s;
        if ($https != on) { return 404; }
        if ($request_method !~ ^(GET|HEAD)$) { return 405; }
        proxy_cache off;
        proxy_hide_header Cache-Control;
        proxy_hide_header Referrer-Policy;
        add_header Cache-Control "private, no-store" always;
        add_header Referrer-Policy no-referrer always;
        add_header X-Content-Type-Options nosniff always;
'''


def nginx(text):
    if MARK in text:
        if GUARD not in text:
            raise ValueError('Modified guard')
        return text
    match=re.search(r'(?ms)^([ \t]*location\s+\^~\s+/sub/\s*\{)(.*?)^([ \t]*\})',text)
    if not match or 'unix:/run/lastvn-subscription/http.sock' not in match[2] or not re.search(r'listen [^;]*\bssl\b',text):
        raise ValueError('Unknown HTTPS site')
    body=re.sub(r'(?mi)^\s*(?:access_log|error_log|server_tokens|client_max_body_size|add_header\s+(?:Cache-Control|Referrer-Policy|X-Content-Type-Options))\s+[^;]*;', '',match[2])
    return ZONE+text[:match.start(2)]+GUARD+body+text[match.end(2):]


def legacy(text):
    # The legacy DE listener is never an authorized source of profiles.
    text=re.sub(r'(?m)^([ \t]*location (?:\^~ )?/(?:logs|sub)/\s*\{)[^{}]*\}',r'\1 access_log off; return 404; }',text)
    if re.search(r'location (?:\^~ )?/(?:logs|sub)/\s*\{(?! access_log off; return 404;)',text):
        raise ValueError('Review legacy locations')
    if 'return 301 https://' in text and 'location ^~ /sub/' not in text and 'location /sub/' not in text:
        text=text.replace('    location / { return 301 https://', '    location ^~ /sub/ { access_log off; return 404; }\n    location / { return 301 https://')
    return text.replace('client_max_body_size 0;', 'client_max_body_size 128m;')


def writer(text):
    template=(ROOT/'lastvn.sh').read_text()
    if 'edit_config()' not in text or 'CONFIG=' not in text:
        raise ValueError('Unknown lastvn writer')
    for name in ('sub_url','log_dir','cmd_logs','install_xray','install_mtg_bin'):
        regex=r'(?ms)^'+name+r'\(\) \{\n.*?^\}$'
        if name=='log_dir':
            replacement='log_dir() { echo /var/log/lastvn; }'
        elif name=='install_xray':
            replacement=template[template.index('install_xray() ('):template.index('# Ускорение сети')].rstrip()
        elif name=='sub_url':
            replacement=template[template.index('sub_base() {'):template.index('# JSON-конфиг')].rstrip()
            if 'sub_base() {' in text:
                continue
        else:
            replacement=re.search(regex,template)[0]
        text=re.sub(regex,lambda _:replacement,text,count=1)
    text=re.sub(r'(?ms)^logs_url\(\) \{\n.*?^\}$','',text)
    text=re.sub(r'(?m)^  bash -c .*XTLS/Xray-install.*remove --purge.*$', '  systemctl disable --now xray',text)
    text=text.replace('chmod 644 "$CONFIG"','chmod 600 "$CONFIG"').replace('cp "$CONFIG" "$CONFIG.bak"','install -m600 "$CONFIG" "$CONFIG.bak"')
    text=text.replace('chmod -R a+rX "$WEB"','chmod 755 "$WEB"')
    text=text.replace('http://$SERVER_IP:$SUB_PORT/', '$(sub_base)/')
    text=text.replace('dir=$(log_dir); mkdir -p "$dir"','dir=$(log_dir); install -d -m700 "$dir"')
    if 'write_web() {\n' in text and 'DE_MANAGED_WEB' not in text:
        text=text.replace('write_web() {\n','write_web() {\n  return 0 # DE_MANAGED_WEB: nginx managed separately\n',1)
    if 'umask 077 # DE' not in text:
        text=text.replace('set -euo pipefail','set -euo pipefail\numask 077 # DE',1)
    if 'install-release.sh' in text or 'chmod 644 "$CONFIG"' in text:
        raise ValueError('Unexpected CLI version')
    sp.run(['bash','-n'],input=text,text=True,check=True)
    return text


def subscription(text):
    if 'lastvn-expiry.json' not in text:
        source=(ROOT/'lastos-subscriptions.py').read_text()
        old='def account_for(token):\n'
        if text.count(old)!=1:
            raise ValueError('Unknown subscription version')
        text=text.replace(old,source[source.index(old):source.index('    with TOKENS.open',source.index(old))])
    compile(text,'subscription','exec')
    return text


def replace(path,data,mode):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(data)
        os.fchmod(f.fileno(),mode)
    os.replace(f.name,path)


def apply():
    if not Path('/etc/lastvn-central-de').is_file():
        sys.exit('DE required')
    run=lambda *args:sp.run(args,check=True)
    unit=sp.check_output(['systemctl','cat','xray'],text=True)
    if 'LoadCredential=config.json:/usr/local/etc/xray/config.json' not in unit:
        sys.exit('Verify Xray service permissions first')
    run('nginx','-t')
    files={SITE:nginx(SITE.read_text()),CLI:writer(CLI.read_text()),SUB:subscription(SUB.read_text())}
    for path in (CONF/'lastvn.conf',CONF/'lastvn-http.conf'):
        if path.exists():
            files[path]=legacy(path.read_text())
    for path in (XR,XR.with_suffix('.json.bak'),XR.with_name('lastvn.env'),XR.with_name('lastvn.tokens')):
        if path.exists():
            if path.is_symlink() or path.stat().st_uid:
                sys.exit('Unexpected config owner or symlink')
            path.chmod(0o600)
    profiles=Path('/var/www/lastvn/sub')
    if profiles.is_symlink():
        sys.exit('Unexpected profile directory')
    if profiles.exists():
        profiles.chmod(0o700)
    for folder in (profiles.parent/'logs',Path('/var/log/lastvn')):
        if folder.is_dir() and not folder.is_symlink():
            folder.chmod(0o700)
    bak=Path(tempfile.mkdtemp(prefix='lastvn-security-',dir='/root'))
    print('Backup',bak,flush=True)
    for path in files:
        if path.is_symlink() or path.stat().st_uid:
            sys.exit('Unexpected file owner or symlink')
        shutil.copy2(path,bak/path.name)
    changed=[]
    try:
        for path,text in files.items():
            if path.read_text()!=text:
                replace(path,text.encode(),stat.S_IMODE(path.stat().st_mode))
                changed.append(path)
        run('nginx','-t')
        run('systemctl','reload','nginx')
        if SUB in changed:
            run('systemctl','restart','lastvn-subscription')
        import time
        for _ in range(50):
            if Path('/run/lastvn-subscription/http.sock').is_socket():
                break
            time.sleep(.1)
        else:
            raise RuntimeError('Subscription socket unavailable')
        for service in ('lastvn-subscription','nginx','xray'):
            run('systemctl','is-active',service)
        if CLI in changed and sp.run(['systemctl','is-active','--quiet','lastvn-monitor']).returncode==0:
            run('systemctl','restart','lastvn-monitor')
    except BaseException:
        for path in changed:
            old=bak/path.name
            replace(path,old.read_bytes(),stat.S_IMODE(old.stat().st_mode))
        sp.run(['systemctl','reload','nginx'])
        if SUB in changed:
            sp.run(['systemctl','restart','lastvn-subscription'])
        raise
    print('DE_SECURITY_OK')


def expire(name,days):
    import hashlib
    import time
    if not 0<=days<=3650:
        sys.exit('Expected 0 to 3650 days')
    if 'lastvn-expiry.json' not in SUB.read_text():
        sys.exit('Install guard first')
    users=dict(line.split() for line in XR.with_name('lastvn.tokens').read_text().splitlines() if line.strip())
    if name not in users:
        sys.exit('No such subscription')
    deadlines=json.loads(TTL.read_text()) if TTL.exists() else {}
    deadlines[hashlib.sha256(users[name].encode()).hexdigest()]=int(time.time())+days*86400
    replace(TTL,json.dumps(deadlines).encode(),0o600)
    print('SUBSCRIPTION_DEADLINE_SET')


if __name__=='__main__':
    if os.geteuid():
        sys.exit('root required')
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if len(sys.argv)==1:
            apply()
        elif len(sys.argv)==4 and sys.argv[1]=='expire':
            expire(sys.argv[2],int(sys.argv[3]))
        else:
            sys.exit('Usage: harden.py [expire LOGIN DAYS]')
