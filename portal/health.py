import delivery
import socket
import ssl
import threading
import time

CHECKS = {'ru':('193.233.250.22',19450,'193-233-250-22.sslip.io'),
          'de':('127.0.0.1',19443,'lastvn.ru')}
results = {}


def probe(key):
    address,port,host = CHECKS[key]
    src = delivery.source()
    if key == 'de' and src:
        address, port = src[0], 443
    with socket.create_connection((address,port),timeout=2,source_address=src) as raw:
        with ssl.create_default_context().wrap_socket(raw,server_hostname=host):
            pass


def sample(key):
    for attempt in range(2):
        try:
            probe(key)
            ok = True
            break
        except (OSError,ValueError):
            ok = False
            if not attempt:
                time.sleep(.5)
    results[key]=(ok,time.monotonic())


def monitor(key):
    while True:
        started=time.monotonic()
        sample(key)
        time.sleep(max(1,5-(time.monotonic()-started)))


def mail_available(host='smtp.yandex.ru'):
    for port in (465,587):
        try:
            with socket.create_connection((host,port),timeout=3,source_address=delivery.source()):
                return True
        except OSError:
            continue
    return False


def configured_mail():
    try:
        cfg = delivery.config()
        if 'postbox' in cfg:
            if not all(cfg['postbox'].get(k) for k in ('sender','key_id','secret')):
                return False
            host = 'postbox.cloud.yandex.net'
            with socket.create_connection((host,443),timeout=3,source_address=delivery.source()) as raw:
                with ssl.create_default_context().wrap_socket(raw,server_hostname=host):
                    return True
        return bool(cfg.get('mail') and cfg.get('password') and mail_available(cfg.get('smtp_host','smtp.yandex.ru')))
    except (OSError,ValueError,TypeError,AttributeError):
        return False


def monitor_mail():
    while True:
        results['mail']=(configured_mail(),time.monotonic())
        time.sleep(30)


def start():
    threading.Thread(target=monitor_mail,daemon=True).start()
    for key in CHECKS:
        threading.Thread(target=monitor,args=(key,),daemon=True).start()


def snapshot():
    now=time.monotonic()
    out={}
    for key in (*CHECKS,"mail"):
        value,stamp=results.get(key,(None,0))
        out[key]=value if 0 <= now-stamp < (70 if key=="mail" else 20) else None
    return out
