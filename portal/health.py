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


def start():
    for key in CHECKS:
        threading.Thread(target=monitor,args=(key,),daemon=True).start()


def snapshot():
    now=time.monotonic()
    out={}
    for key in CHECKS:
        value,stamp=results.get(key,(None,0))
        out[key]=value if now-stamp < 70 else None
    return out
