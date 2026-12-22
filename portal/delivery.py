"""LastVN verification mail. Never log message bodies, recipients or credentials."""
import datetime
import hashlib
import hmac
import http.client
import json
import os
import smtplib
import ssl
import sys
from contextlib import contextmanager
from email.utils import formatdate, make_msgid
from pathlib import Path


def source():
    ip = os.environ.get("LASTVN_WEB_IPV4")
    return (ip, 0) if ip else None


def config():
    folder = Path(os.environ.get('CREDENTIALS_DIRECTORY', '/etc/lastvn-mail'))
    cfg=json.loads((folder/'smtp.json').read_bytes())
    if os.getenv('LASTVN_MX_ENABLED')=='1':
        account=json.loads((folder/'support.json').read_bytes())
        if (account.get('mail')!='support@lastvn.ru' or account.get('smtp_host')!='mail.lastvn.ru'
                or not account.get('password')):
            raise ValueError('Invalid support SMTP credential')
        cfg.setdefault('notify_to',cfg['mail'])
        cfg.setdefault('support',cfg['mail'])
        cfg.pop('postbox',None)
        cfg.update(mail=account['mail'],smtp_host=account['smtp_host'],password=account['password'])
    return cfg


def postbox(cfg, recipient, msg):
    host = 'postbox.cloud.yandex.net'
    path = '/v2/email/outbound-emails'
    payload = json.dumps({
        'FromEmailAddress':cfg['sender'],
        'Destination':{'ToAddresses':[recipient]},
        **({'ReplyToAddresses':[str(msg['Reply-To'])]} if msg['Reply-To'] else {}),
        'Content':{'Simple':{'Subject':{'Data':str(msg['Subject']),'Charset':'UTF-8'},
                             'Body':{'Text':{'Data':msg.get_body(preferencelist=('plain',)).get_content(),'Charset':'UTF-8'}, **({'Html':{'Data':msg.get_body(preferencelist=('html',)).get_content(),'Charset':'UTF-8'}} if msg.is_multipart() else {})}}}
    }).encode()
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    headers = {'content-type':'application/json','host':host,'x-amz-date':stamp}
    signed = ';'.join(headers)
    canonical = '\n'.join(('POST',path,'',''.join(f'{k}:{v}\n' for k,v in headers.items()),
                           signed,hashlib.sha256(payload).hexdigest()))
    parts = (stamp[:8],'ru-central1','ses','aws4_request')
    scope = '/'.join(parts)
    key = ('AWS4'+cfg['secret']).encode()
    for part in parts:
        key = hmac.digest(key,part.encode(),'sha256')
    string = 'AWS4-HMAC-SHA256\n'+stamp+'\n'+scope+'\n'+hashlib.sha256(canonical.encode()).hexdigest()
    sig = hmac.digest(key,string.encode(),'sha256').hex()
    headers['Authorization'] = f"AWS4-HMAC-SHA256 Credential={cfg['key_id']}/{scope}, SignedHeaders={signed}, Signature={sig}"
    conn = http.client.HTTPSConnection(host,443,timeout=12,source_address=source())
    try:
        conn.request('POST',path,payload,headers)
        response = conn.getresponse()
        print('POSTBOX_443_HTTP',response.status,flush=True)
        if response.status != 200 or not json.loads(response.read(65536)).get('MessageId'):
            raise RuntimeError('POSTBOX_DELIVERY_FAILED')
    finally:
        conn.close()


@contextmanager
def authenticated(cfg):
    host = cfg.get('smtp_host','smtp.yandex.ru')
    context = ssl.create_default_context()
    for port in (465,587):
        server = None
        try:
            if port == 465:
                server = smtplib.SMTP_SSL(host,port, source_address=source(), local_hostname="lastvn.ru", timeout=5,context=context)
            else:
                server = smtplib.SMTP(host,port, source_address=source(), local_hostname="lastvn.ru", timeout=5)
                server.starttls(context=context)
            server.login(cfg['mail'],cfg['password'])
        except OSError as exc:
            if server:
                server.close()
            print('SMTP',port,type(exc).__name__,getattr(exc,'smtp_code',getattr(exc,'errno',None)),flush=True)
            if isinstance(exc,smtplib.SMTPAuthenticationError) or port==587:
                raise
            continue
        try:
            print('SMTP_AUTH_OK',port,flush=True)
            yield server
        finally:
            server.close()
        return


def deliver(msg,mail,cfg):
    from mail_layout import decorate
    decorate(msg)
    if 'postbox' in cfg:
        return postbox(cfg['postbox'],mail,msg)
    msg['Date'] = formatdate(localtime=True)
    msg['Message-ID'] = make_msgid(domain=cfg['mail'].split('@')[-1])
    if cfg.get('mail')=='support@lastvn.ru':
        msg.replace_header('From','LastVN Support <support@lastvn.ru>')
    with authenticated(cfg) as server:
        refused = server.send_message(msg,from_addr=cfg['mail'],to_addrs=[mail])
        if refused:
            raise smtplib.SMTPRecipientsRefused(refused)
        print('SMTP_ACCEPTED',flush=True)


if __name__ == '__main__':
    drop = Path('/etc/systemd/system/lastvn-portal.service.d/90-postbox.conf')
    unit = drop.read_text().splitlines() if drop.exists() else []
    selected = next((n for n in ('portal-smtp.json','portal-postbox.json')
                     if 'LoadCredential=smtp.json:/etc/lastvn-mail/'+n in unit),None)
    if selected and 'CREDENTIALS_DIRECTORY' not in os.environ:
        settings=json.loads((Path('/etc/lastvn-mail')/selected).read_bytes())
    else:
        settings=config()
    if 'postbox' in settings:
        print('POSTBOX_443_CONFIGURED')
    else:
        try:
            with authenticated(settings):
                pass
        except OSError:
            sys.exit('SMTP_UNAVAILABLE')
