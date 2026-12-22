"""Private DE mailbox. prepare -> serve -> activate. No DNS writes or test mail."""
import fcntl, imaplib, ipaddress, json, os, re, secrets, shutil, smtplib
import ssl, subprocess as sp, sys, tempfile, time, urllib.request
from pathlib import Path

ROOT=Path('/opt/lastvn-mx')
CFG=ROOT/'config'
HOST='mail.lastvn.ru'
USER='support@lastvn.ru'
IMAGE='ghcr.io/docker-mailserver/docker-mailserver@sha256:740a0ad7b2ed966b207e1294a6d4fc177a5b094016f610ed428612302bd6cec7'
COMPOSE=['docker','compose','-p','lastvn-mx','-f',str(ROOT/'compose.yaml')]
SITE=Path('/etc/nginx/conf.d/lastvn-mail-acme.conf')
CERT=Path('/etc/letsencrypt/live')/HOST
HOOK=Path('/etc/letsencrypt/renewal-hooks/deploy/lastvn-mx')
PORTAL=Path('/opt/lastvn-portal')
BACK=ROOT/'previous'
SECRET=ROOT/'support.json'
APP='lastvn-portal'
ALERT='lastvn-mail'
ALERT_FILE=Path('/usr/local/sbin/lastvn-mail')

def run(*cmd,data=None,timeout=120):
    return sp.check_output(cmd,input=data,timeout=timeout).decode().strip()

def require(ok,code):
    if not ok: raise RuntimeError(code)

def write(path,body,mode=0o600):
    path.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(body.encode() if isinstance(body,str) else body)
        os.fchmod(f.fileno(),mode)
    os.replace(f.name,path)

def owned(path,body,mode=0o600):
    if path.exists(): require(path.read_text()==body,'CUSTOM_FILE '+str(path))
    else: write(path,body,mode)

def ip():
    return (ROOT/'ipv4').read_text().strip()

def dkim():
    record=(CFG/'opendkim/keys/lastvn.ru/mail.txt').read_text()
    value=''.join(re.findall(r'"([^"]*)"',record))
    require('v=DKIM1' in value and 'p=' in value,'DKIM_ERROR')
    return value

def dns(name,kind):
    url=f'https://dns.google/resolve?name={name}&type={kind}'
    with urllib.request.urlopen(url,timeout=10) as r: reply=json.load(r)
    require(reply['Status'] in (0,3),'DNS_LOOKUP_FAILED')
    return [x['data'].replace('" "', '').strip('"').rstrip('.') for x in reply.get('Answer',[]) if x['type']==kind]

def prepare():
    require(PORTAL.is_dir() and os.uname().machine=='x86_64','DE_AMD64_ONLY')
    require(not BACK.exists(),'ALREADY_ACTIVATED')
    require(shutil.disk_usage('/var/lib/docker').free>5*1024**3,'NEED_5_GIB_FREE')
    run('docker','compose','version')
    route=json.loads(run('ip','-j','-4','route','get','1.1.1.1'))[0]['prefsrc']
    require(ipaddress.IPv4Address(route).is_global,'NO_PUBLIC_IPV4')
    require(not ROOT.is_symlink(),'BAD_PATH')
    ROOT.mkdir(mode=0o700,exist_ok=True)
    require(ROOT.stat().st_uid==0 and ROOT.stat().st_mode & 0o077==0,'PRIVATE_DIR_REQUIRED')
    owned(ROOT/'ipv4',route)
    owned(ROOT/'de.py',Path(__file__).read_text())
    CFG.mkdir(exist_ok=True)
    run('docker','pull',IMAGE,timeout=600)
    if not SECRET.exists():
        require(not (CFG/'postfix-accounts.cf').exists(),'ACCOUNT_EXISTS')
        write(SECRET,json.dumps(dict(mail=USER,password=secrets.token_urlsafe(32),smtp_host=HOST)))
    if not (CFG/'postfix-accounts.cf').exists():
        hashed=run('openssl','passwd','-6','-stdin',data=(json.loads(SECRET.read_text())['password']+'\n').encode())
        write(CFG/'postfix-accounts.cf',USER+'|{SHA512-CRYPT}'+hashed+'\n')
    owned(CFG/'postfix-virtual.cf','postmaster@lastvn.ru '+USER+'\nabuse@lastvn.ru '+USER+'\n')
    if not (CFG/'opendkim/keys/lastvn.ru/mail.txt').exists():
        run('docker','run','--rm','--network','none','--hostname',HOST,'-v',f'{CFG}:/tmp/docker-mailserver',
            '--entrypoint','/usr/local/bin/open-dkim',IMAGE,'domain','lastvn.ru','keysize','2048')
    owned(ROOT/'compose.yaml',f"""services:
  mx:
    image: {IMAGE}
    hostname: mail.lastvn.ru
    restart: unless-stopped
    stop_grace_period: 1m
    mem_limit: 1g
    cpus: 0.75
    ports:
      - "{route}:25:25"
      - "{route}:465:465"
      - "{route}:993:993"
    environment:
      SSL_TYPE: manual
      SSL_CERT_PATH: /tls/fullchain.pem
      SSL_KEY_PATH: /tls/privkey.pem
      PERMIT_DOCKER: none
      SPOOF_PROTECTION: "1"
      POSTMASTER_ADDRESS: support@lastvn.ru
      ENABLE_AMAVIS: "0"
      ENABLE_CLAMAV: "0"
      ENABLE_OPENDKIM: "1"
      ENABLE_OPENDMARC: "1"
      ENABLE_POLICYD_SPF: "1"
      POSTFIX_INET_PROTOCOLS: ipv4
      DOVECOT_INET_PROTOCOLS: ipv4
      POSTFIX_MAILBOX_SIZE_LIMIT: "1073741824"
      ENABLE_UPDATE_CHECK: "0"
    volumes:
      - ./config:/tmp/docker-mailserver
      - ./tls:/tls:ro
      - ./data:/var/mail
      - ./state:/var/mail-state
      - ./logs:/var/log/mail
    logging:
      options:
        max-size: "10m"
        max-file: "3"
""")
    run(*COMPOSE,'config','-q')
    print('MAIL_PREPARED\nA mail',route,'\nPTR',route,HOST)
    print('TXT @ v=spf1 ip4:'+route+' ~all\nTXT mail._domainkey',dkim())
    print('TXT _dmarc v=DMARC1; p=none')

def verify_ip():
    require(dns(HOST,1)==[ip()] and not dns(HOST,28),'WAIT_FOR_MAIL_A')

def check():
    verify_ip()
    ctx=ssl.create_default_context()
    password=json.loads(SECRET.read_text())['password']
    with smtplib.SMTP_SSL(HOST,465,timeout=6,context=ctx) as client:
        client.login(USER,password)
    with imaplib.IMAP4_SSL(HOST,993,ssl_context=ctx,timeout=6) as inbox:
        inbox.login(USER,password)
        require(inbox.select('INBOX',readonly=True)[0]=='OK','INBOX_ERROR')
    with smtplib.SMTP(HOST,25,timeout=6) as client:
        client.starttls(context=ctx)
    print('MAIL_TLS_SMTP_IMAP_OK')

def renew():
    for name in ['fullchain.pem','privkey.pem']:
        write(ROOT/'tls'/name,(CERT/name).read_bytes())
    run(*COMPOSE,'restart','mx')

def serve():
    verify_ip()
    require(shutil.which('certbot'),'CERTBOT_REQUIRED')
    require(not BACK.exists(),'ALREADY_ACTIVATED')
    site="""server {
    listen 80;
    server_name mail.lastvn.ru;
    location ^~ /.well-known/acme-challenge/ { root /var/www/lastvn-acme; }
    location / { return 404; }
}
"""
    fresh=not SITE.exists()
    owned(SITE,site,0o644)
    try:
        run('nginx','-t')
        run('systemctl','reload','nginx')
    except BaseException:
        if fresh: SITE.unlink()
        raise
    run('certbot','certonly','--webroot','-w','/var/www/lastvn-acme','-d',HOST,'--cert-name',HOST,
        '--non-interactive','--keep-until-expiring',timeout=200)
    for name in ['fullchain.pem','privkey.pem']:
        write(ROOT/'tls'/name,(CERT/name).read_bytes())
    owned(HOOK,'#!/bin/sh\n[ "$RENEWED_LINEAGE" = "'+str(CERT)+'" ] || exit 0\nexec /usr/bin/python3 -IB /opt/lastvn-mx/de.py renew\n',0o700)
    run(*COMPOSE,'up','-d','--wait','--wait-timeout','150',timeout=180)
    for i in range(10):
        try:
            check()
            break
        except (OSError,imaplib.IMAP4.error):
            if i==9: raise
            time.sleep(3)
    print('NOW_ADD_MX @ 10 mail.lastvn.ru.')

def gate():
    check()
    require(dns(ipaddress.ip_address(ip()).reverse_pointer,12)==[HOST],'WAIT_FOR_PTR')
    require(dns('lastvn.ru',15)==['10 '+HOST],'WAIT_FOR_MX')
    require(dkim() in dns('mail._domainkey.lastvn.ru',16),'WAIT_FOR_DKIM')
    spf=[s for s in dns('lastvn.ru',16) if s.startswith('v=spf1')]
    require(len(spf)==1 and 'ip4:'+ip() in spf[0].split(),'WAIT_FOR_SPF')
    require(any(s.startswith('v=DMARC1') for s in dns('_dmarc.lastvn.ru',16)),'WAIT_FOR_DMARC')
    # Only read the greeting. No recipient, message or authentication sent.
    mx=min(dns('yandex.ru',15),key=lambda x:int(x.split()[0])).split()[1]
    with smtplib.SMTP(mx,25,timeout=10,source_address=(ip(),0)) as remote:
        require(remote.noop()[0]==250,'OUTBOUND_SMTP_FAILED')

def drop(service):
    return Path('/etc/systemd/system')/(service+'.service.d')/'99-lastvn-support.conf'

def active(unit):
    return sp.run(['systemctl','is-active','--quiet',unit]).returncode==0

def restart(units):
    run('systemctl','daemon-reload')
    for unit in units:
        run('systemctl','restart',unit)
    for i in range(15):
        time.sleep(1)
        try:
            body=run('curl','-q','-fsS','--noproxy','*','--max-time','3','--unix-socket',
                '/run/lastvn-portal/http.sock','-H','Origin: https://lastvn.ru','-H',
                'Content-Type: application/json','-d','{"op":"status","detail":"auth"}','http://localhost/account/')
            if json.loads(body).get('auth') and all(active(s) for s in units): return
        except (ValueError,sp.CalledProcessError): pass
    raise RuntimeError('SERVICE_FAILED')

def rollback():
    manifest=json.loads((BACK/'manifest').read_text())
    for path,mode in manifest['files'].items():
        write(Path(path),(BACK/Path(path).name).read_bytes(),mode)
    for unit in manifest.get('created',manifest['units']): drop(unit).unlink(missing_ok=True)
    restart(manifest['units'])
    BACK.rename(ROOT/('restored-'+str(time.time_ns())))
    print('PREVIOUS_SENDER_RESTORED')

def sender_files(units):
    patches={}
    def change(path,old,new):
        text=patches.get(path,path.read_text())
        require(not path.is_symlink(),'UNSAFE_FILE '+str(path))
        if text.count(new)==1 and (old in new or old not in text):
            return
        require(text.count(old)==1,'UNKNOWN_VERSION '+str(path))
        patches[path]=text.replace(old,new)

    def overlay(path,folder):
        prefix=f"    return json.loads(({folder}/'smtp.json').read_bytes())"
        if folder=='directory': prefix='    return json.loads((directory / "smtp.json").read_bytes())'
        original=f"""    cfg=json.loads(({folder}/'smtp.json').read_bytes())
    if os.getenv('LASTVN_MX_ENABLED')=='1':
        cfg.setdefault('notify_to',cfg['mail'])
        cfg.setdefault('support',cfg['mail'])
        cfg.pop('postbox',None)
        cfg.update(json.loads(({folder}/'support.json').read_bytes()))
    return cfg"""
        updated=f"""    cfg=json.loads(({folder}/'smtp.json').read_bytes())
    if os.getenv('LASTVN_MX_ENABLED')=='1':
        account=json.loads(({folder}/'support.json').read_bytes())
        if (account.get('mail')!='support@lastvn.ru' or account.get('smtp_host')!='mail.lastvn.ru'
                or not account.get('password')):
            raise ValueError('Invalid support SMTP credential')
        cfg.setdefault('notify_to',cfg['mail'])
        cfg.setdefault('support',cfg['mail'])
        cfg.pop('postbox',None)
        cfg.update(mail=account['mail'],smtp_host=account['smtp_host'],password=account['password'])
    return cfg"""
        change(path,original if original in path.read_text() else prefix,updated)

    delivery=PORTAL/'delivery.py'
    overlay(delivery,'folder')
    change(delivery,'    with authenticated(cfg) as server:',"""    if cfg.get('mail')=='support@lastvn.ru':
        msg.replace_header('From','LastVN Support <support@lastvn.ru>')
    with authenticated(cfg) as server:""")
    if "host = cfg.get('smtp_host','smtp.yandex.ru')" in delivery.read_text():
        require(all(method+'(host,port,' in delivery.read_text() for method in ('SMTP_SSL','SMTP')),
                'UNKNOWN_SMTP_HOST')
    else:
        for method in ('SMTP_SSL','SMTP'):
            change(delivery,method+"('smtp.yandex.ru',port,",method+"(cfg.get('smtp_host','smtp.yandex.ru'),port,")
    health=PORTAL/'health.py'
    change(health,'def mail_available():',"def mail_available(host='smtp.yandex.ru'):")
    change(health,"('smtp.yandex.ru',port)","(host,port)")
    change(health,'and mail_available())',"and mail_available(cfg.get('smtp_host','smtp.yandex.ru')))")
    if ALERT in units:
        path=ALERT_FILE
        overlay(path,'directory')
        if 'SMTP_SSL(cfg.get("smtp_host", "smtp.yandex.ru"), 465' not in path.read_text():
            change(path,'SMTP_SSL("smtp.yandex.ru", 465','SMTP_SSL(cfg.get("smtp_host","smtp.yandex.ru"), 465')
        if 'message["From"] = message["To"]' in path.read_text():
            change(path,'message["From"] = message["To"] = cfg["mail"]',
                   'message["From"] = cfg["mail"]\n    message["To"] = cfg.get("notify_to", cfg["mail"])')
        require('cfg.get("notify_to",' in patches.get(path,path.read_text()),'CHECK_ALERT_RECIPIENT')
    for path,text in patches.items(): compile(text,str(path),'exec')
    return patches


def verify_sender(units):
    for unit in units:
        pid=run('systemctl','show','-p','MainPID','--value',unit)
        env=Path(f'/proc/{pid}/environ').read_bytes().split(b'\0')
        require(b'LASTVN_MX_ENABLED=1' in env,'CHECK_DROPIN')
        cred=next(v.split(b'=',1)[1].decode() for v in env if v.startswith(b'CREDENTIALS_DIRECTORY='))
        folder=Path(f'/proc/{pid}/root')/cred.lstrip('/')
        require((folder/'support.json').read_bytes()==SECRET.read_bytes(),'CHECK_CREDENTIAL')
        require(json.loads((folder/'smtp.json').read_bytes()).get('mail'),'CHECK_BASE_MAIL')
        # Mirror the web service's source binding without sending a message.
        address=next((v.split(b'=',1)[1].decode() for v in env if v.startswith(b'LASTVN_WEB_IPV4=')),None)
        src=(address,0) if unit==APP and address else None
        with smtplib.SMTP_SSL(HOST,465,timeout=6,context=ssl.create_default_context(),source_address=src) as client:
            client.login(USER,json.loads(SECRET.read_bytes())['password'])
            try:
                require(client.mail(USER)[0]==250,'SENDER_REJECTED')
            finally:
                client.rset()
        print('SMTP_SENDER_OK',unit,USER)


def activate():
    require(active(APP),'CHECK_PORTAL')
    require(SECRET.is_file() and not SECRET.is_symlink() and SECRET.stat().st_uid==0
            and not SECRET.stat().st_mode & 0o077,'CHECK_SUPPORT_CREDENTIAL')
    account=json.loads(SECRET.read_bytes())
    require(account.get('mail')==USER and account.get('smtp_host')==HOST
            and account.get('password'),'INVALID_SUPPORT_CREDENTIAL')
    units=[APP]+([ALERT] if active(ALERT) else [])
    patches=sender_files(units)
    unit_text=f'[Service]\nEnvironment=LASTVN_MX_ENABLED=1\nLoadCredential=support.json:{SECRET}\n'
    missing=[]
    for unit in units:
        path=drop(unit)
        require(not path.is_symlink() and not path.parent.is_symlink(),'UNSAFE_DROPIN')
        if path.exists():
            require(path.read_text()==unit_text,'EXISTING_DROPIN')
        else:
            missing.append(unit)
    gate()
    if not patches and not missing:
        verify_sender(units)
        print('SUPPORT_SENDER_CONFIGURED',*units)
        return
    require(not BACK.exists(),'CHECK_PREVIOUS_DEPLOYMENT')
    BACK.mkdir()
    manifest={'units':units,'files':{},'created':missing}
    for path in patches:
        manifest['files'][str(path)]=path.stat().st_mode & 0o777
        shutil.copyfile(path,BACK/path.name)
    write(BACK/'manifest',json.dumps(manifest))
    try:
        for path,text in patches.items(): write(path,text,manifest['files'][str(path)])
        for unit in missing:
            write(drop(unit),unit_text)
        restart(units)
        verify_sender(units)
    except BaseException:
        rollback()
        raise
    print('SUPPORT_SENDER_CONFIGURED',*units)

if __name__=='__main__':
    os.umask(0o077)
    require(os.geteuid()==0,'ROOT_ONLY')
    # A previous installation can still own the old rollback manifest.
    if sys.argv[1:] in (['sender'],['undo-sender']):
        BACK=ROOT/'previous-sender-v2'
    actions=dict(sender=activate,**{'undo-sender':rollback},prepare=prepare,serve=serve,check=gate,activate=activate,rollback=rollback,renew=renew)
    require(len(sys.argv)==2 and sys.argv[1] in actions,'prepare | serve | check | sender | undo-sender | activate | rollback')
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        actions[sys.argv[1]]()
