"""Transactional DE portal update, no VPN restarts."""

import ast
import fcntl, getpass, hashlib, json, os, re, shutil, subprocess, sys, tempfile, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import entry_fix
import install

APP = Path("/opt/lastvn-portal")
NG = Path("/etc/nginx/conf.d/lastvn-domain.conf")
SECRET = Path("/etc/lastvn-portal-oidc.json")
UNIT = Path("/etc/systemd/system/lastvn-portal.service.d/zz-oidc.conf")
PREVIOUS = {
    "auth_box.py": "cd9e714f69248e3b0f017eb9ca7ff18504d755f63948f1d711a0b879efa9fa19",
    "portal.py": "33fe49c3d16a90432303f1040ce825b622fb5dac247d61ba2e18c3e57ff00b32",
    "index.html": "9522752c3c18db9fc9fea9d7daa959b3f0516be7cb241232b3ce4f2df23e7ce4",
}
COMBINED = {
    "telegram_bot.py": "93c9f644af379855389398d1adb4a789b76806c3d6c65ebf0f7eaa2a5618909d",
    "portal.py": "fb745a7a8c8de1865f400bba3023d56cc087f002849d2d214ce11289dc9e6d91",
    "index.html": "087a89bd05df6d4f5a91f644dd3747d82cd6bef5dcf05f6b50f8d96babe1f28a",
}
PRE_CUTOVER = {'telegram_bot.py': '15ac4d15a080623a51d6d92257925d9a066179702f4e3fd467412d9924c235de', 'delivery.py': '8258ac913283d1e1a40b0209dd161a2e8cbf0c3b45aca33775f12da7cbd85891', 'health.py': '797e111dd9501c7916f4026107bd5379138cd126da8d1f107a28b7f8e35088dc', 'portal.py': '404fd69863294c610999e76a8f43a70c5e970edfadbc4e6a5bc9e96f15c5be21'}
BASE = {
    "auth_box.py": "27b7d92ea41e38d2f84e995bd46562ed0342a717c5e6a2adfdcca86a1c13dde9",
    "delivery.py": "2b84b0afac0cdd92842d28ee1a6ea4342c6329b0735a08d53d9dff15da125bf6",
    "telegram_bot.py": "ab4966c175b6ac04b45df48a568774aeee32e7a67a11ffb1113286533857096d",
    "portal.py": "868e154534bb20bfde4eb547d75327f7aa6888bc61252e0ae33bd1d4ab3503b4",
    "health.py": "36047b915f6b8785c9a50274f8502d35c6b90ce68e1a4c497ac641da5cbb8063",
    "index.html": "7301ed8a0addb0ced922dfc0b2ef10992b07aa6f3562e16e5105d4e5a452c280",
}
PAGE = "0f0ca77c4f55c265910f7ac44a39ec958abfc29ec57a9d2563925946e2406ebd"
WHEEL = "https://files.pythonhosted.org/packages/50/ca/44de4e75f8aadc457f0634be3b542815078ded46dca30efb960edeecad6e/pyjwt-2.15.1-py3-none-any.whl"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def static_page(text):
    # Only the public, identical HTML shell. Never cache account or callback data.
    def optimize(match):
        block = match.group()
        if 'try_files /index.html =404;' not in block:
            return block
        block = block.replace('add_header Cache-Control "no-store" always;',
                              'add_header Cache-Control "private, no-cache" always;')
        if not re.search(r'(?m)^\s*gzip\s', block):
            block = block.replace('try_files /index.html =404;',
                                  'try_files /index.html =404;\n        gzip on;')
        return block
    return re.sub(r'location = / \{[^{}]*\}', optimize, text)


def guard(text):
    text = static_page(text)
    # The public port can differ from the internal listener behind the VPN.
    rule = r'set $portal_pair "$http_host|$http_origin"; if ($portal_pair !~* "^(lastvn[.]ru(:443)?[|]https://lastvn[.]ru|lastvn[.]ru:19443[|]https://lastvn[.]ru:19443)$") { return 403; }'
    if rule in text:
        return text
    for port in ("", ":19443"):
        old = 'if ($http_origin != "https://lastvn.ru' + port + '") { return 403; }'
        if text.count(old) == 1 and "server_name lastvn.ru;" in text:
            return text.replace(old, rule)
    raise ValueError("Unknown portal origin guard")


def callback(text):
    block = (HERE / "telegram_callback.conf").read_text()
    anchor = "    location = /account/ {"
    if block in text:
        return text
    if (
        text.count(anchor) != 1
        or "server_name lastvn.ru;" not in text
        or "/auth/telegram/" in text
        or "ssl proxy_protocol" not in text
    ):
        raise ValueError("Unknown nginx layout")
    return text.replace(anchor, block + anchor)


def write(path, data, mode):
    path.parent.mkdir(exist_ok=True, mode=0o755)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data)
        os.fchmod(f.fileno(), mode)
    os.replace(f.name, path)


def activate():
    for args in (
        ["nginx", "-t"],
        ["systemctl", "daemon-reload"],
        ["systemctl", "restart", "lastvn-portal"],
        ["systemctl", "reload", "nginx"],
    ):
        subprocess.run(args, check=True)


def check_redirect(url):
    from urllib.parse import parse_qs, urlsplit

    target = urlsplit(url)
    params = parse_qs(target.query, keep_blank_values=True, strict_parsing=True)
    if (target.scheme != "https" or target.netloc != "oauth.telegram.org"
            or target.path != "/auth" or target.fragment
            or params.get("redirect_uri") != ["https://lastvn.ru/auth/telegram/callback"]
            or params.get("response_type") != ["code"]
            or params.get("code_challenge_method") != ["S256"]):
        raise ValueError("Invalid Telegram redirect_uri or PKCE")


def verify(page, enabled):
    address = os.environ.get("LASTVN_WEB_IPV4", "127.0.0.1")
    entry_fix.verify(page, address)
    curl = [
        "curl",
        "-q",
        "--noproxy",
        "*",
        "-fsS",
        "--max-time",
        "6",
        "--resolve",
        f"lastvn.ru:443:{address}",
    ]
    me = json.loads(
        subprocess.check_output(
            curl
            + [
                "-H",
                "Origin: https://lastvn.ru",
                "-H",
                "Content-Type: application/json",
                "-d",
                '{"op":"me"}',
                "https://lastvn.ru/account/",
            ]
        )
    )
    print("TELEGRAM_BOT_READY" if me.get("bot") else "TELEGRAM_BOT_PENDING")
    if me.get("telegram_login") is not enabled:
        raise ValueError("OIDC capability mismatch")
    if enabled:
        # Never follow the provider link or print the authorization state.
        for port in (443, 19443):
            origin = "https://lastvn.ru" + (":19443" if port == 19443 else "")
            reply = subprocess.check_output(curl[:-1] + [
                f"lastvn.ru:{port}:{address}", "-H", "Origin: " + origin,
                "-H", "Content-Type: application/json", "-d",
                json.dumps({"op": "telegram_begin", "origin": origin}), origin + "/account/",
            ])
            check_redirect(json.loads(reply)["url"])
            print("TELEGRAM_LOCAL_URL_OK", port, "https://lastvn.ru/auth/telegram/callback")
    if (
        enabled
        and subprocess.check_output(
            curl
            + [
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "https://lastvn.ru/auth/telegram/callback",
            ]
        )
        != b"303"
    ):
        raise ValueError("Callback missing")


def subscription_csp():
    import base64
    key = base64.b64encode(hashlib.sha256(install.subscription_js().encode()).digest()).decode()
    return f"default-src 'none'; script-src 'sha256-{key}'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"


def subscription_location(text):
    import harden
    # The origin behind HAProxy gets its IP from PROXY v2 only on loopback.
    proxied = "ssl proxy_protocol" in text
    suffix = "front" if proxied else "direct"
    key = "$proxy_protocol_addr" if proxied else "$binary_remote_addr"
    zones = harden.ZONE.replace("$binary_remote_addr",key).replace("lv_sub_",f"lv_{suffix}_sub_")
    guard = harden.GUARD.replace("lv_sub_",f"lv_{suffix}_sub_")
    block = "    location ^~ /sub/ {" + guard + """        proxy_pass_request_headers off;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header Accept $http_accept;
        proxy_set_header Sec-Fetch-Mode $http_sec_fetch_mode;
        proxy_set_header User-Agent $http_user_agent;
        proxy_hide_header Content-Security-Policy;
        add_header Content-Security-Policy "SUB_CSP" always;
        proxy_ignore_headers Set-Cookie;
        proxy_hide_header Set-Cookie;
        proxy_pass http://unix:/run/lastvn-subscription/http.sock:;
    }
"""
    block = block.replace("SUB_CSP", subscription_csp())
    previous_block = block
    address = "$proxy_protocol_addr" if proxied else "$remote_addr"
    block = block.replace("        proxy_hide_header Content-Security-Policy;",
        f"        proxy_set_header X-LastVN-Address {address};\n"
        "        proxy_set_header X-LastVN-Model $http_x_device_model;\n"
        "        proxy_set_header X-LastVN-Hwid $http_x_hwid;\n"
        "        proxy_set_header X-LastVN-ID $http_x_device_id;\n"
        "        proxy_set_header X-LastVN-OS $http_x_device_os;\n"
        "        proxy_set_header X-LastVN-Version $http_x_ver_os;\n"
        "        proxy_hide_header Content-Security-Policy;")
    if zones in text:
        # Only the script digest may differ on a subsequent bundle update.
        key = subscription_csp().split("sha256-")[1].split("'")[0]
        pattern = re.escape(block).replace(re.escape(key), r"[A-Za-z0-9+/]{43}=")
        if not re.search(pattern, text):
            pattern = re.escape(previous_block).replace(re.escape(key), r"[A-Za-z0-9+/]{43}=")
        if text.count("/sub/") != 1 or not re.search(pattern, text):
            raise ValueError("Modified subscription location")
        return re.sub(pattern, lambda _: block, text)
    anchor = "    location = /account/ {"
    if text.count(anchor)!=1 or "server_name lastvn.ru;" not in text or "/sub/" in text:
        raise ValueError("Unexpected subscription location")
    offset = text.index("\n")+1 if text.startswith("#") else 0
    return text[:offset] + zones + text[offset:].replace(anchor,block+anchor)


def known_assets(block):
    # Old builds embedded different bundles. Admit only data literals and
    # known card() implementations. Never discard arbitrary executable code.
    nodes = ast.parse(block).body
    if len(nodes)!=4:
        return False
    for node,name in zip(nodes,("PORTAL_GUIDE","PORTAL_CSS","PORTAL_JS")):
        if not (isinstance(node,ast.Assign) and len(node.targets)==1
                and isinstance(node.targets[0],ast.Name) and node.targets[0].id==name
                and isinstance(node.value,ast.Constant) and isinstance(node.value.value,str)):
            return False
    card = nodes[-1]
    if not isinstance(card,ast.FunctionDef) or card.decorator_list:
        return False
    return digest(ast.get_source_segment(block,card).strip().encode()) in {
        digest((HERE / "card.py").read_bytes().strip()),
        # Early interactive build, plus variants emitted by site_links.patch.
        "9105b452d41851d498d37cdc70228b0bdf3f2382009fe05b8ceadc956e53dfb5",
        "e80e162663c42aa8f6afd607929584f73e9076d560dbb925ad094ffd03ecd6a0",
        "653e9ed86c813e6cd94ad96220e733f55771ebfd838a693dc824dd2310951def",
        "846bde4fce335ac1103e6a03195a17d0750548279529c86b551056ee84f57ae2",
        "c34161ccb5424abe6db3977aa1f506f97b0aa0db292469a55e0c7128e53da53f",
        "4c54f3164e667b7d8f4e2ad9443ec509a48503482c219d98abb2ed584c3b810f",
        "3841b223fb82488acb9dd7631074fb3e2e847cc62bcbdb3b53db43aad70c82cc",
        "95f18b3045bc5423971220400a73f8d03c493a7789e8c058521657075f93ebdd",
        "facb8f996d124afc9b92b3930df74080a7f553716e87396e3040afbc7d56f3c8",
        "1a263ff9230108a8534fba08665aa84bb507e4a5d498aa6b5e6be8e95c9187fc",
    }


def web_subscription(source):
    """Adapt only the verified browser response when a local renderer differs."""
    call = """self.answer(200, card(nick, used, quota, rate, location.path, bool(settings),
                                  uploaded=uploaded, has_ru_split=has_ru_split), "text/html; charset=utf-8")"""
    adapted = call.replace(" card(", " _lv_web_card(")
    assets = install.renderer().split("\n", 1)[1]
    for name in ("PORTAL_GUIDE", "PORTAL_CSS", "PORTAL_JS"):
        assets = assets.replace(name, "_LV_WEB_" + name)
    assets = assets.replace("def card(", "def _lv_glass_card(", 1)
    adapter = assets + """def _lv_web_card(*args, **kwargs):
    original = card(*args, **kwargs)
    if not CENTRAL_DE or not isinstance(original, bytes) or 'Моя подписка'.encode() not in original:
        return original
    return _lv_glass_card(*args, **kwargs)


"""
    if "_lv_web_card" in source:
        if source.count(adapter)==1 and source.count(adapted)==1 and call not in source:
            return source
        raise ValueError("Modified subscription adapter")
    try:
        return subscription_page(source)
    except ValueError as exc:
        if str(exc) != "VERSION_MISMATCH subscription":
            raise

    # Keep the original module including custom checks and the entire machine
    # profile branch. Accept only the known call inside Handler.do_GET.
    tree = ast.parse(source)
    cards = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name=="card"]
    handlers = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name=="Handler"]
    expected = ast.parse((HERE/"card.py").read_text()).body[0]
    if (len(cards)!=1 or cards[0].decorator_list or ast.dump(cards[0].args)!=ast.dump(expected.args)
            or len(handlers)!=1 or handlers[0].decorator_list or source.count(call)!=1
            or "_LV_WEB_" in source or "_lv_glass_card" in source):
        raise ValueError("Unknown subscription interface " + digest(source.encode())[:12])
    handler = handlers[0]
    methods = [n for n in handler.body if isinstance(n, ast.FunctionDef) and n.name=="do_GET"]
    if len(methods)!=1 or call not in ast.get_source_segment(source, methods[0]):
        raise ValueError("Unknown HTML response")
    pos = sum(map(len, source.splitlines(keepends=True)[:handler.lineno-1]))
    result = source[:pos] + adapter + source[pos:].replace(call, adapted, 1)
    compile(result, str(install.SUB), "exec")
    print("BROWSER_ADAPTER_READY", digest(source.encode())[:12])
    return result


def subscription_page(source):
    start = "# LastVN interactive renderer"
    end = "def account_for("
    if start not in source and source.count("def card(")==1 and source.count(end)==1:
        reference=(HERE.parent/"lastos-subscriptions.py").read_text()
        def classic(text):
            return text[text.index("def card("):text.index(end)].strip()
        if classic(source)==classic(reference):
            return install.patch(source)
    if source.count(start) != 1 or source.count(end) != 1:
        raise ValueError("VERSION_MISMATCH subscription")
    a = source.index(start)
    b = source.index(end, a)
    replacement = install.renderer()
    known = {
        "3a501c8284363e28240a364bcde952a63152dcef2e776ebcc2d823d37c50a283",
        "82451fe12a3fb4bf9669637eb51e0a258e66b55100249a0918683281d639cf5f",
        "be67d29fb31d360db3749748809f50cbf1bdce1f6154292779cc8c2f982dddb0",
    }
    if source[a:b] != replacement and digest(source[a:b].encode()) not in known and not known_assets(source[a:b]):
        raise ValueError("VERSION_MISMATCH subscription")
    result = source[:a] + replacement + source[b:]
    compile(result, str(install.SUB), "exec")
    return result


SMTP = Path("/etc/lastvn-mail/smtp.json")
MAIL_OVERRIDE = UNIT.with_name("90-postbox.conf")
POSTBOX_UNIT = "[Service]\nLoadCredential=\nLoadCredential=smtp.json:/etc/lastvn-mail/portal-postbox.json\n"


PORTAL_SMTP = SMTP.with_name("portal-smtp.json")
SMTP_UNIT = POSTBOX_UNIT.replace("portal-postbox.json", "portal-smtp.json")


def prepare_mail(files, repair=False):
    """Select direct SMTP only after TLS + AUTH. Keep unknown overrides intact."""
    import mail_ready

    override = MAIL_OVERRIDE.read_text() if MAIL_OVERRIDE.is_file() else ""
    if override and override not in (POSTBOX_UNIT, SMTP_UNIT) and not override.startswith("# Direct SMTP verified."):
        print("MAIL_CUSTOM_OVERRIDE_PRESERVED")
        return
    try:
        settings = json.loads((PORTAL_SMTP if override == SMTP_UNIT else SMTP).read_bytes())
    except (OSError, ValueError):
        settings = {}
    outcome = mail_ready.check(settings)
    print(outcome)
    if repair and not outcome.startswith("SMTP_TLS_AUTH_OK") and sys.stdin.isatty():
        sender = input("Yandex sender email (Enter = keep current configuration): ").strip()
        if sender:
            if not re.fullmatch(r"[a-zA-Z0-9._+%-]+@[a-zA-Z0-9.-]+[.][a-zA-Z]{2,63}",sender):
                sys.exit("Invalid sender. No changes.")
            cfg = dict(mail=sender, password=getpass.getpass("Yandex SMTP app password: ").strip())
            if isinstance(settings,dict) and settings.get("support"):
                cfg["support"] = settings["support"]
            outcome = mail_ready.check(cfg)
            print(outcome)
            if outcome.startswith("SMTP_TLS_AUTH_OK"):
                files[PORTAL_SMTP] = json.dumps(cfg).encode()
                files[MAIL_OVERRIDE] = SMTP_UNIT.encode()
                print("SMTP_READY")
                return
    if not outcome.startswith("SMTP_TLS_AUTH_OK"):
        print("MAIL_UNCHANGED", "POSTBOX" if override == POSTBOX_UNIT else "CHECK_SMTP_CREDENTIALS")
        return
    if override == POSTBOX_UNIT:
        # A comment-only drop-in restores the unit's own smtp.json credential.
        files[MAIL_OVERRIDE] = b"# Direct SMTP verified. Use the base unit credential.\n"
    print("SMTP_READY")


def deploy(files, enabled):
    backup = Path(tempfile.mkdtemp(dir="/root", prefix="lastvn-login-"))
    print("BACKUP", backup, flush=True)
    old = {}
    for path in files:
        if path.is_symlink() or path.parent.is_symlink():
            raise ValueError("Unexpected symlink")
        saved = backup / path.relative_to("/")
        if path.exists():
            saved.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, saved)
            old[path] = saved
        else:
            old[path] = None
    page = files[APP / "index.html"]
    try:
        for path, data in files.items():
            mode = path.stat().st_mode & 0o777 if path in (install.SUB, Path("/usr/local/sbin/lastos-admin")) else 0o644
            write(path, data, 0o600 if path in (SECRET, PORTAL_SMTP, Path("/root/lastvn-de-links.tsv")) else mode)
        if install.SUB in files:
            subprocess.run(["systemctl", "restart", "lastvn-subscription"], check=True)
        activate()
        for attempt in range(10):
            time.sleep(1)
            try:
                verify(page, enabled)
                if install.SUB in files:
                    subprocess.run(["systemctl", "is-active", "--quiet", "lastvn-subscription"], check=True)
                if NG in files:
                    install.check_profiles(sample=True)
                    if os.environ.get("LASTVN_WEB_IPV4"):
                        import cutover
                        cutover.verify()
                break
            except Exception:
                if attempt == 9:
                    raise
    except BaseException:
        for path, saved in old.items():
            if saved:
                write(path, saved.read_bytes(), saved.stat().st_mode & 0o777)
            else:
                path.unlink(missing_ok=True)
        if install.SUB in files:
            subprocess.run(["systemctl", "restart", "lastvn-subscription"], check=True)
        activate()
        print("FILES_ROLLED_BACK")
        raise
    print("PORTAL_OK Telegram enabled =", enabled)


def main():
    os.umask(0o077)
    try:
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

        Argon2id(
            salt=bytes(16), length=32, iterations=3, lanes=1, memory_cost=65536
        ).derive(b"preflight")
    except Exception:
        sys.exit(
            "Argon2id requires cryptography >=44 with OpenSSL support. No changes made."
        )
    if sys.argv[1:] not in (["check"], ["apply"], ["apply","--smtp"], ["apply","--web"]):
        sys.exit("check | apply [--smtp | --web]")
    subprocess.run([sys.executable, "-IB", str(HERE / "build.py")], check=True)
    files = {
        APP / name: (HERE / name).read_bytes()
        for name in (*BASE, "telegram_login.py", "session_risk.py", "invitations.py")
    }
    files[APP / "oidc.py"] = (HERE.parent / "control/oidc.py").read_bytes()
    for path, data in files.items():
        if path.suffix == ".py":
            compile(data, str(path), "exec")
    if digest(files[APP / "index.html"]) != PAGE:
        sys.exit("BUILD_MISMATCH")
    if sys.argv[1] == "check":
        import domain

        block = callback(domain.TLS)
        if callback(block) != block:
            raise ValueError("Callback")
        import cutover
        block = cutover.canonical(guard(block))
        if subscription_location(subscription_location(block)) != subscription_location(block):
            raise ValueError("Non-idempotent subscription guard")
        subscription_page((HERE.parent/"lastos-subscriptions.py").read_text())
        print("BUILD_OK")
        return
    if (
        os.geteuid()
        or not Path("/etc/lastvn-central-de").is_file()
        or not Path("/run/lastvn-portal/http.sock").is_socket()
    ):
        sys.exit("DE_PORTAL_REQUIRED")
    with open("/run/lock/lastos-admin.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for name, sha in BASE.items():
            current = (APP / name).read_bytes()
            if current != files[APP / name] and digest(current) not in (
                sha,
                PREVIOUS.get(name),
                PRE_CUTOVER.get(name),
                COMBINED.get(name),
                {"portal.py":"5145e212bb4a7cd3825df5bfc0641639756a230cfb95feec775c1e71395bf774",
                 "index.html":"d40206147ed69b64f2b71a04bee43fa6d8959652400861bf68a8dd3fc7794082"}.get(name),
                {"portal.py":"582db2f585157c3b1c9379c8c820463f06d7e1e8d8003f91c21707f6145cbe55",
                 "telegram_bot.py":"841cce71e43e324ca4866e4f2239af608bd5fe4a2ea86ac1fce67694dcc64050",
                 "index.html":"c054dec5eacfb4e47a0cec091a5f1a582ac40b113682523f595d7a46ea00dcdb"}.get(name),
                {"portal.py":"1df492ca6a7d0f2d6afffff0bc5edbd19c4bd069ccf239476a5e4d6227305a1c",
                 "index.html":"2ddc591675bed054d3bde224da191f95000669f3947bd04586a29c625fab465b"}.get(name),
                {"portal.py": "8e43d267c7e9ab0c48a19144dfe48fae9d3eae16eabbd0731dc53167b11d16ac",
                 "index.html": "9cbfcec17bcb2a5c6549e5d6af35fc1ff3f39e95a25ba6452ed01f09c848b511"}.get(name),
                "f99ed29e1e4165174b9be14e4c85e007b4e330d5f21a3e48ab3948be5473b600" if name == "index.html" else None,
                "b6ad1cfb8dd6627cdeacfdb86dea4903b9e84ad265024d4c411b30568966a603" if name == "index.html" else None,
            ):
                sys.exit("VERSION_MISMATCH " + name)
        print("Telegram callback https://lastvn.ru/auth/telegram/callback")
        web = "--web" in sys.argv
        if web:
            import cutover
            cutover.preflight()
            client = ""
        elif SECRET.is_file():
            client = input("Telegram Web Login Client ID (Enter = keep existing): ").strip()
        else:
            client = input("Telegram Web Login Client ID (or SKIP to leave Telegram disabled): ").strip()
            if not client:
                sys.exit("TELEGRAM_CLIENT_ID_REQUIRED. No changes made.")
            if client == "SKIP":
                client = ""
        if client:
            if not re.fullmatch("[1-9][0-9]{4,19}", client) or not sys.stdin.isatty():
                sys.exit("Invalid ID or terminal")
            secret = getpass.getpass("Web Login Client Secret: ").strip()
            if not secret or ":" in secret:
                sys.exit("Use Web Login secret, never bot token")
            files[SECRET] = json.dumps(dict(client_id=client, secret=secret)).encode()
        enabled = bool(client or SECRET.exists())
        files[NG] = guard(NG.read_text()).encode()
        direct = NG.with_name("lastvn-domain-direct.conf")
        if direct.is_file() and "$http_origin" in direct.read_text():
            files[direct] = guard(direct.read_text()).encode()
        if enabled:
            files[UNIT] = f"[Service]\nLoadCredential=oidc.json:{SECRET}\n".encode()
            files[NG] = callback(files[NG].decode()).encode()
            wheel = APP / "pyjwt.whl"
            data = (
                wheel.read_bytes()
                if wheel.exists()
                else subprocess.check_output(
                    ["curl", "-q", "-fsS", "--max-time", "30", WHEEL]
                )
            )
            if (
                digest(data)
                != "42d59d631f7768a1028a64c7ff581a9bf7519804daf91fc5b6c56e30eec5e193"
            ):
                sys.exit("PyJWT hash mismatch")
            files[wheel] = data
        original = install.SUB.read_text()
        updated = web_subscription(original) if web or "_lv_web_card" in original else subscription_page(original)
        if updated != original:
            files[install.SUB] = updated.encode()
        files[NG] = subscription_location(files[NG].decode()).encode()
        if direct in files:
            files[direct] = subscription_location(files[direct].decode()).encode()
        print("SUBSCRIPTION_UI_VALIDATED")
        if web:
            cutover.prepare(files, NG, direct)
        else:
            prepare_mail(files, repair="--smtp" in sys.argv)
        deploy(files, enabled)


if __name__ == "__main__":
    main()
