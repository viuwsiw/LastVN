import delivery
import socket
import ssl
import threading
import time

CHECKS = {'ru':('193.233.250.22',19450,'193-233-250-22.sslip.io'),
          'de':('127.0.0.1',19443,'92-243-74-67.sslip.io')}
results = {}


def monitor(key):
    address,port,host = CHECKS[key]
    while True:
        try:
            with socket.create_connection((address,port),timeout=3) as raw:
                with ssl.create_default_context().wrap_socket(raw,server_hostname=host):
                    ok = True
        except OSError:
            ok = False
        results[key]=(ok,time.monotonic())
        time.sleep(30)


def mail_available():
    for port in (465,587):
        try:
            with socket.create_connection(('smtp.yandex.ru',port),timeout=3):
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
            with socket.create_connection((host,443),timeout=3) as raw:
                with ssl.create_default_context().wrap_socket(raw,server_hostname=host):
                    return True
        return bool(cfg.get('mail') and cfg.get('password') and mail_available())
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
        out[key]=value if now-stamp < 70 else None
    return out
