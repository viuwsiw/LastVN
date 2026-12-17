"""DE website migration. Keep the VPN listeners and existing subscription tokens."""
import http.client
import json
import os
from pathlib import Path
import re
import socket
import subprocess

from dedicated_web import WEB, VPN, front
import domain
import mail_ready

DROP = Path("/etc/systemd/system/lastvn-portal.service.d/85-web-address.conf")
LINKS = Path("/root/lastvn-de-links.tsv")
ADMIN = Path("/usr/local/sbin/lastos-admin")
ENV = f"[Service]\nEnvironment=LASTVN_WEB_IPV4={WEB}\n".encode()
ROOT = "    location = / { add_header Referrer-Policy no-referrer always; return 302 https://lastvn.ru/; }"
RETIRED = "    location = /account/ { access_log off; return 410; }"


def preflight():
    cfg = domain.FRONT.read_text()
    if f"use_backend lastvn_ru if {{ dst {WEB} }}" not in cfg:
        from native_https import BIND, LISTEN, NG
        if BIND not in cfg or LISTEN[:-1] not in NG.read_text():
            raise ValueError("Dedicated web listener required")
    front.validate(cfg)
    records = {r[4][0] for r in socket.getaddrinfo(domain.DOMAIN,443,type=socket.SOCK_STREAM)}
    ru_edge = Path('/etc/systemd/system/lastvn-web-wg.socket').is_file()
    if records != {WEB} and not (ru_edge and records == {'193.233.250.22'}):
        raise ValueError("Unexpected local DNS for lastvn.ru")
    with socket.socket() as test:
        test.bind((WEB,0))
    os.environ["LASTVN_WEB_IPV4"] = WEB
    # Test the running credentials without sending a message or replacing them.
    if mail_ready.main(web=True):
        raise ValueError("New IP SMTP readiness failed. No changes.")


def canonical(text):
    if 'set $portal_pair' not in text or 'server_name lastvn.ru;' not in text:
        raise ValueError("Expected strict Host and Origin guard")
    text = text.replace("        # Only the exact public origin above can reach the legacy API.\n","")
    text, count = re.subn(r"proxy_set_header Origin (?:https://(?:92-243-74-67[.]sslip[.]io|lastvn[.]ru)(?::19443)?|\$http_origin);",
                          "proxy_set_header Origin $http_origin;",text)
    if count!=1 or domain.OLD in text:
        raise ValueError("Unexpected proxy Origin")
    return text


def retire(text):
    if domain.OLD not in text or "location ^~ /sub/" not in text or "server_name lastvn.ru;" in text:
        raise ValueError("Unknown legacy host")
    for route,replacement,marker in (("/",ROOT,"/opt/lastvn-portal"),("/account/",RETIRED,"/run/lastvn-portal/http.sock")):
        pattern = r"(?m)^[ \t]*location\s+=\s+"+route+r"\s*\{(?:[^{}]|\{[^{}]*\})*\}"
        matches = re.findall(pattern,text)
        if len(matches)!=1 or not (matches[0].strip()==replacement.strip() or marker in matches[0]
                                    or route=="/" and "return 308 https://lastvn.ru/" in matches[0]):
            raise ValueError("Unknown legacy location "+route)
        text = re.sub(pattern,lambda _:replacement,text)
    return text


def prepare(files, ng, direct):
    if DROP.exists() and DROP.read_bytes()!=ENV:
        raise ValueError("Custom web source override")
    files[DROP] = ENV
    for path in (ng,direct):
        files[path] = canonical(files[path].decode()).encode()
    files[domain.SITE] = retire(domain.SITE.read_text()).encode()
    if LINKS.is_file():
        original = LINKS.read_bytes()
        updated = original.replace(b"https://92-243-74-67.sslip.io:19443/sub/", b"https://lastvn.ru/sub/")
        if updated != original:
            files[LINKS] = updated
    if ADMIN.is_file():
        source = ADMIN.read_text()
        old = 'print(f"https://{host}:{port}/sub/{records()[name]}")'
        if source.count(old)==1:
            if ADMIN.stat().st_uid or ADMIN.stat().st_gid or ADMIN.stat().st_mode & 0o022:
                raise ValueError("Unexpected CLI permissions")
            new = source.replace(old,'print(f"https://lastvn.ru/sub/{records()[name]}")')
            compile(new,str(ADMIN),"exec")
            files[ADMIN] = new.encode()


def check_profile(token):
    if not re.fullmatch("[a-f0-9]{32}",token):
        raise ValueError("Invalid token format")
    for ip,host in ((WEB,domain.DOMAIN),(VPN,domain.OLD)):
        for port in (443,19443):
            for html in (True,False):
                conn = http.client.HTTPSConnection(host,port,timeout=6)
                conn._create_connection = lambda addr,timeout,*args: socket.create_connection((ip,port),timeout)
                try:
                    path = "/sub/"+token+("" if html else "?format=profile")
                    conn.request("GET",path,headers={"Accept":"text/html" if html else "text/plain"})
                    r = conn.getresponse()
                    body = r.read()
                    mime = r.headers.get_content_type()
                    if (r.status!=200 or not body or mime!=("text/html" if html else "text/plain")
                            or (html and b'data-ui="glass-subscription"' not in body)):
                        raise ValueError("Subscription endpoint mismatch")
                finally:
                    conn.close()


def verify():
    env = subprocess.check_output(["systemctl","show","lastvn-portal","-p","Environment","--value"],text=True)
    if "LASTVN_WEB_IPV4="+WEB not in env.split():
        raise ValueError("Source IP was not loaded")
    for port in (443,19443):
        reply = subprocess.check_output(["curl","-q","--noproxy","*","-sS","--max-time","6",
            "--resolve",f"{domain.OLD}:{port}:{VPN}","-o","/dev/null","-w","%{http_code} %{redirect_url}",
            f"https://{domain.OLD}:{port}/"])
        if reply!=b"302 https://lastvn.ru/":
            raise ValueError("Unexpected legacy redirect")
    items = json.loads(Path("/run/lastvn-data/accounts.json").read_bytes())
    for item in items.values():
        if item["active"]:
            check_profile(item["token"])
            print("NEW_AND_LEGACY_PROFILE_OK")
            break
    print("WEB_CUTOVER_OK",WEB)
