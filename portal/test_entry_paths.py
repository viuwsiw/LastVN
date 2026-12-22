"""Offline TLS/Origin/WebCrypto test using real nginx, HAProxy, Xray and portal."""

import json
import secrets
import subprocess as sp
import sys
import tempfile
import threading
import time
from contextlib import ExitStack, closing
from pathlib import Path

import login_fix
import domain
import split_front
import dedicated_web
import cutover
import portal
from test_domain import port

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core-routing"))
import portal_route
import portal_alt
import entry_check
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"control"))
import oidc
from urllib.parse import parse_qs,urlsplit


def run(tmp, nginx, haproxy, xray):
    from playwright.sync_api import sync_playwright

    web, front, socks = port(), port(), port()
    (tmp / "logs").mkdir()
    page = Path(__file__).with_name("index.html").read_bytes()
    (tmp / "index.html").write_bytes(page)
    cert, key = tmp / "fullchain.pem", tmp / "privkey.pem"
    sp.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=lastvn.ru",
            "-addext",
            "subjectAltName=DNS:lastvn.ru,DNS:"+domain.OLD,
            "-out",
            cert,
            "-keyout",
            key,
        ],
        check=True,
        stderr=sp.DEVNULL,
    )
    pem = sp.check_output(["openssl", "x509", "-in", cert, "-pubkey", "-noout"])
    der = sp.check_output(["openssl", "pkey", "-pubin", "-outform", "der"], input=pem)
    import base64
    import hashlib

    pin = base64.b64encode(hashlib.sha256(der).digest()).decode()
    text = (
        domain.TLS.replace("29444", str(web))
        .replace(str(domain.CERT), str(tmp))
        .replace("/opt/lastvn-portal", str(tmp))
        .replace("/run/lastvn-portal", str(tmp))
    )
    text=cutover.canonical(login_fix.guard(text))
    alternate = port()
    direct = (text.replace(f":{web} ssl proxy_protocol", f":{alternate} ssl")
             .replace("$proxy_protocol_addr", "$remote_addr")
             .replace('"https://lastvn.ru"', '"https://lastvn.ru:19443"'))
    text = (login_fix.subscription_location(text) + login_fix.subscription_location(direct)).replace(
        "/run/lastvn-subscription/http.sock", str(tmp/"sub.sock"))
    callback=Path(__file__).with_name("telegram_callback.conf").read_text().replace("/run/lastvn-portal",str(tmp))
    text=text.replace("    location = /account/ {",callback+"    location = /account/ {",1)
    legacy = f"""server {{
    listen 127.0.0.1:{alternate} ssl;
    server_name {domain.OLD};
    ssl_certificate {cert};
    ssl_certificate_key {key};
    location ^~ /sub/ {{ return 200 "import"; }}
    location /ws {{ return 200 "transport"; }}
    {login_fix.install.API}
}}"""
    text += cutover.retire(legacy)
    temp_dirs = "".join(f"{kind}_temp_path {tmp}/{kind}; " for kind in
                        ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
    (tmp / "nginx.conf").write_text(f"pid {tmp}/nginx.pid; events {{}} http {{ access_log off; " + temp_dirs + text + " }")
    base = domain.front(Path(__file__).with_name("front.cfg").read_text())
    cfg = dedicated_web.render(split_front.render(base, split_front.LUA))
    cfg = cfg.replace(str(split_front.LUA),str(Path("split_hello.lua").resolve())).replace(dedicated_web.WEB, "127.0.0.2")
    (tmp / "ha.cfg").write_text(
        cfg.replace("[::]:443 v4v6", f"127.0.0.1:{front}\n    bind 127.0.0.2:{front}")
        .replace(":29444", ":" + str(web))
        .replace("24000", "128")
        .replace(":29443", ":1")
        .replace(":19443", ":"+str(alternate))
    )
    out = json.loads(json.dumps(portal_route.OUT))
    out["settings"]["redirect"] = f"127.0.0.1:{web}"
    alt = json.loads(json.dumps(portal_route.ALT_OUT))
    alt["settings"]["redirect"] = f"127.0.0.1:{alternate}"
    tunnel = {
        "log": {"loglevel": "none"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks,
                "protocol": "socks",
                "settings": {"udp": False},
                "sniffing": {
                    "enabled": True,
                    "destOverride": ["tls"],
                    "routeOnly": True,
                },
            }
        ],
        "outbounds": [{"tag": "block", "protocol": "blackhole"}, out, alt],
        "routing": {"rules": [portal_route.RULE, portal_route.ALT_RULE]},
    }
    # Exercise the actual upgrade against a dead RU exit, never public destinations.
    policy = {
        "outbounds": [portal_route.OUT, {"tag":"direct","protocol":"freedom"}],
        "routing": {"rules":[portal_route.RULE, {"type":"field","domain":["domain:ru"],"outboundTag":"ru-v4"}]},
    }
    tunnel["routing"] = json.loads(portal_alt.website(Path("test"), json.dumps(policy).encode()))["routing"]
    tunnel["outbounds"].extend({"tag":tag, "protocol":"blackhole"} for tag in ("direct","ru-v4"))
    (tmp / "x.json").write_text(json.dumps(tunnel))
    import os
    os.environ["LASTVN_WEB_IPV4"]="127.0.0.2"
    portal.DATA = tmp
    portal.SNAP = tmp / "snapshot"
    portal.SNAP.write_text("{}")
    portal.init()
    password = secrets.token_urlsafe(24)
    with closing(portal.connect()) as db, db:
        db.execute(
            "INSERT INTO users VALUES('fixture',?,?,NULL,NULL)",
            portal.new_password(password),
        )
        db.execute("INSERT INTO telegram VALUES('fixture',123)")
    class Provider(oidc.Telegram):
        def verify(self,code,verifier,nonce):
            if code=="join-fixture":
                return "guest-sub",456,"Guest"
            assert code=="fixture-"+mode and verifier and nonce
            return "sub-id",123,"untrusted"
    portal.OIDC=Provider("123456","fixture")
    with ExitStack() as stack:
        from http.server import BaseHTTPRequestHandler
        class Sub(BaseHTTPRequestHandler):
            def log_message(self, *args): pass
            def do_GET(self):
                assert "Cookie" not in self.headers
                self.send_response(200)
                self.send_header("Set-Cookie", "bad=1")
                self.end_headers()
                self.wfile.write((self.path + self.headers["Accept"]).encode())
        sub = stack.enter_context(portal.Server(str(tmp/"sub.sock"), Sub))
        threading.Thread(target=sub.serve_forever, daemon=True).start()
        stack.callback(sub.shutdown)
        api = stack.enter_context(portal.Server(str(tmp / "http.sock"), portal.Handler))
        threading.Thread(target=api.serve_forever, daemon=True).start()
        stack.callback(api.shutdown)
        for args in (
            [
                nginx,
                "-p",
                str(tmp) + "/",
                "-c",
                tmp / "nginx.conf",
                "-g",
                "daemon off;",
            ],
            [haproxy, "-db", "-f", tmp / "ha.cfg"],
            [xray, "run", "-c", tmp / "x.json"],
        ):
            proc = stack.enter_context(sp.Popen(args, stdout=sp.DEVNULL))
            stack.callback(proc.terminate)
            time.sleep(0.25)
            assert proc.poll() is None
        import http.client, ssl, gzip, socket
        for listener in (front,alternate):
            for path,expected in (("/?private=1",302),("/account/",410),("/sub/fixture",200),("/ws",200)):
                c = http.client.HTTPSConnection(domain.OLD,listener,context=ssl.create_default_context(cafile=str(cert)),timeout=5)
                c._create_connection = lambda addr,timeout,*args: socket.create_connection(("127.0.0.1",listener),timeout)
                c.request("POST" if path=="/account/" else "GET",path)
                r=c.getresponse()
                assert r.status==expected,(path,r.status)
                if expected==302: assert r.getheader("Location")=="https://lastvn.ru/"
                if expected==200: assert r.read()==(b"transport" if path=="/ws" else b"import")
                c.close()
        print("LEGACY_HOST_OK")
        for address,listener in (("127.0.0.2",front),("127.0.0.1",front),("127.0.0.1",alternate)):
            ctx = ssl.create_default_context(cafile=str(cert))
            for method,query,mime in (("GET","","text/html"),("GET","?format=profile","text/plain"),("POST","","text/plain")):
                c = http.client.HTTPSConnection("lastvn.ru", listener, context=ctx, timeout=5)
                c._create_connection = lambda addr,timeout,*args: socket.create_connection((address,listener),timeout)
                path = "/sub/"+"a"*32+query
                c.request(method,path,headers={"Accept":mime,"Cookie":"fixture=1"})
                res=c.getresponse()
                assert res.status == (405 if method=="POST" else 200), res.status
                assert not res.getheader("Set-Cookie")
                assert res.getheader("Content-Security-Policy")==login_fix.subscription_csp()
                if method=="GET": assert res.read()==(path+mime).encode()
                c.close()
            etag = None
            for n in range(20):
                conn = http.client.HTTPSConnection("lastvn.ru", listener, context=ctx, timeout=5)
                conn._create_connection = lambda addr,timeout,*args: socket.create_connection((address,listener),timeout)
                try:
                    headers = {"Host":"lastvn.ru","Accept-Encoding":"gzip"}
                    if etag:
                        headers["If-None-Match"] = etag
                    conn.request("GET","/",headers=headers)
                    reply = conn.getresponse()
                    assert reply.status == (304 if etag else 200)
                    body = reply.read()
                    if not etag:
                        assert reply.getheader("Cache-Control")=="private, no-cache"
                        assert gzip.decompress(body)==page
                        etag = reply.getheader("ETag")
                        assert etag
                    else:
                        assert not body
                finally:
                    conn.close()
            print("REFRESH_20_OK",address,listener)
        pw = stack.enter_context(sync_playwright())
        for mode in ("front", "direct-19443", "xray", "xray-19443"):
            args = [
                "--no-sandbox",
                "--ignore-certificate-errors-spki-list=" + pin,
                "--disable-background-networking",
                "--disable-quic",
            ]
            if mode in ("front", "direct-19443"):
                launcher = Path(__file__).with_name("LastVN.cmd").read_text()
                assert "for %%P in (19443 443) do (\n  call :probe %%P IPv4" in launcher
                mapping = next(line.strip()[13:-1] for line in launcher.splitlines()
                               if line.strip().startswith('set "mapping=--host-resolver-rules='))
                assert mapping == "--host-resolver-rules=MAP lastvn.ru 83.141.87.71"
                args += [
                    "--no-proxy-server",
                    mapping.replace("lastvn.ru 83.141.87.71", f"lastvn.ru:19443 127.0.0.1:{alternate}") +
                    f", MAP lastvn.ru:443 127.0.0.1:{front}, MAP * ~NOTFOUND",
                ]
            else:
                args += [
                    f"--proxy-server=socks5://127.0.0.1:{socks}",
                    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
                ]
            browser = pw.chromium.launch(executable_path="/usr/bin/chromium", args=args)
            try:
                p = browser.new_page()
                p.set_default_timeout(6000)
                errors = []
                p.on("pageerror", lambda exc, failures=errors: failures.append(exc))
                p.on(
                    "response",
                    lambda r, failures=errors: (
                        failures.append(r.status) if r.status >= 400 else None
                    ),
                )
                now = time.monotonic()
                portal.health.results.update(
                    ru=(True, now), de=(True, now), mail=(False, now)
                )
                res = p.goto("https://lastvn.ru:19443/" if mode.endswith("-19443") else "https://lastvn.ru/")
                assert res.status == 200 and res.body() == page
                p.locator("#auth.up").wait_for()
                assert p.locator("#ru.up,#de.up").count() == 2
                assert p.locator("#mailState,#mailMessage").count() == 0
                assert p.locator("#report div").count() == 3
                assert "Почт" not in p.locator("#checks").text_content()
                p.locator("#enter").click()
                p.locator("#panel input[name=login]").fill("fixture")
                p.locator("#panel input[name=password]").fill(password)
                p.locator("#panel button[type=submit]").click()
                p.locator("#user").wait_for()
                assert "fixture" in p.locator("#user").inner_text()
                p.reload()
                p.locator("#user").wait_for()
                p.locator("[data-go=logout]").click()
                p.wait_for_url("**/#top")
                portal.tg.username,portal.tg.token="fixture_bot","fixture"
                try:
                    with closing(portal.connect()) as db:
                        code=portal.tg.issue(portal,db,123,"login:")
                    p.locator("#enter").click()
                    assert p.get_by_role("button",name="Войти через Telegram",exact=True).get_attribute("data-go")=="telegramLogin"
                    p.locator("[data-go=tglogin]").click()
                    assert p.locator("#panel a[href*='start=login']").count()==1
                    p.locator("#panel input[name=code]").fill(code)
                    p.locator("#panel button[type=submit]").click()
                    p.locator("#user").wait_for()
                    assert "fixture" in p.locator("#user").inner_text()
                    p.locator("[data-go=logout]").click()
                    p.wait_for_url("**/#top")
                    print(mode,"BOT_CODE_OK")
                finally:
                    portal.tg.username=portal.tg.token=""
                if mode in ("front","direct-19443","xray","xray-19443"):
                    def provider(route):
                        q=parse_qs(urlsplit(route.request.url).query)
                        assert q["redirect_uri"]==[oidc.CALLBACK] and q["code_challenge_method"]==["S256"]
                        route.fulfill(status=302,headers={"Location":oidc.CALLBACK+"?code=fixture-"+mode+"&state="+q["state"][0]})
                    p.route("https://oauth.telegram.org/**",provider)
                    p.locator("#enter").click()
                    p.get_by_role("button",name="Войти через Telegram",exact=True).click()
                    p.locator("#user").wait_for()
                    assert "fixture" in p.locator("#user").inner_text()
                    assert p.url==res.url+"#account", p.url
                    assert not any(c["name"]==portal.oidc_login.BROWSER for c in p.context.cookies())
                    print(mode,"MOCK_OIDC_OK")
                if mode=="front":
                    p.locator("[data-go=logout]").click()
                    p.wait_for_url("**/#top")
                    token=secrets.token_urlsafe(32)
                    with closing(portal.connect()) as db,db:
                        db.execute("INSERT INTO portal_invites VALUES('req','fixture','guest','AWAITING_REGISTRATION',?,?,NULL,?)",(portal.digest(token),int(time.time())+600,int(time.time())))
                    def join(route):
                        state=parse_qs(urlsplit(route.request.url).query)["state"][0]
                        route.fulfill(status=302,headers={"Location":oidc.CALLBACK+"?code=join-fixture&state="+state})
                    p.route("https://oauth.telegram.org/**",join)
                    p.goto("https://lastvn.ru/#invite="+token)
                    p.locator("[data-go=telegramLogin]").click()
                    p.wait_for_url("**/#join")
                    codes=[]
                    portal.send=lambda recipient,purpose,code: codes.append((recipient,purpose,code))
                    p.locator("#panel input[name=recovery]").fill("guest@example.org")
                    p.locator("#panel input[name=login]").fill("guest")
                    p.locator("#panel input[name=password]").fill(password)
                    p.locator("#panel button[type=submit]").click()
                    p.locator("#panel input[name=code]").wait_for()
                    assert len(codes)==1 and codes[0][:2]==("guest@example.org","bind")
                    p.locator("#panel input[name=code]").fill(codes[0][2])
                    p.locator("#panel button[type=submit]").click()
                    p.locator("#user").wait_for()
                    assert "guest@example.org" in p.locator("#user").inner_text()
                    assert 'guest'  in p.locator('#user').inner_text() and not p.locator('#sub').count()
                    print("INVITE_OIDC_REGISTER_NO_VPN_OK")
                assert not errors, errors
                print(mode, "TLS STATUS JWE LOGIN SESSION LOGOUT OK")
            finally:
                browser.close()
        # Exercise TLS sniffing via SOCKS and the FakeDNS destination separately.
        portal_route.PAGE = tmp / "index.html"
        portal_route.OUT = out
        def verify(*args):
            results = entry_check.check(*args)
            assert results[0] == "page=OK" and results[1].startswith("status=ru/de/auth/mail=")
            assert results[1][-2] == "1" and results[2:] == ["me=OK", "auth_key=OK"]
        for address,listener in (("127.0.0.2",front),("127.0.0.1",front),("127.0.0.1",alternate)):
            for host,origin,status in [('lastvn.ru','https://lastvn.ru','200'),('lastvn.ru:19443','https://lastvn.ru:19443','200'),('lastvn.ru','https://lastvn.ru:19443','403'),('lastvn.ru','null','403'),('lastvn.ru','https://other.test','403')]:
                code=sp.check_output(['curl','-q','-sS','--noproxy','*','--cacert',str(cert),'--connect-to',f'lastvn.ru:443:{address}:{listener}','-H','Host: '+host,'-H','Origin: '+origin,'-H','Content-Type: application/json','-d','{"op":"me"}','-o','/dev/null','-w','%{http_code}','https://lastvn.ru/account/'])
                assert code.decode()==status,(host,origin,code)
        print("ORIGIN_MATRIX_OK")
        assert entry_check.direct(443, front, cert) == ["page=OK", "status=ru/de/auth/mail=1110", "me=OK", "auth_key=OK"]
        assert entry_check.direct(19443, alternate, cert) == ["page=OK", "status=ru/de/auth/mail=1110", "me=OK", "auth_key=OK"]
        portal_route.probe(xray, cert, check=verify)
        portal_route.ALT_OUT = alt
        portal_route.probe(xray, cert, check=verify, alternate=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as root:
        run(Path(root), *sys.argv[1:])
