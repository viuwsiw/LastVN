"""Transactional DE portal update, no VPN restarts."""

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
    "portal.py": "33fe49c3d16a90432303f1040ce825b622fb5dac247d61ba2e18c3e57ff00b32",
    "index.html": "9522752c3c18db9fc9fea9d7daa959b3f0516be7cb241232b3ce4f2df23e7ce4",
}
COMBINED = {
    "telegram_bot.py": "93c9f644af379855389398d1adb4a789b76806c3d6c65ebf0f7eaa2a5618909d",
    "portal.py": "fb745a7a8c8de1865f400bba3023d56cc087f002849d2d214ce11289dc9e6d91",
    "index.html": "087a89bd05df6d4f5a91f644dd3747d82cd6bef5dcf05f6b50f8d96babe1f28a",
}
BASE = {
    "telegram_bot.py": "ab4966c175b6ac04b45df48a568774aeee32e7a67a11ffb1113286533857096d",
    "portal.py": "868e154534bb20bfde4eb547d75327f7aa6888bc61252e0ae33bd1d4ab3503b4",
    "health.py": "36047b915f6b8785c9a50274f8502d35c6b90ce68e1a4c497ac641da5cbb8063",
    "index.html": "7301ed8a0addb0ced922dfc0b2ef10992b07aa6f3562e16e5105d4e5a452c280",
}
PAGE = "9cbfcec17bcb2a5c6549e5d6af35fc1ff3f39e95a25ba6452ed01f09c848b511"
WHEEL = "https://files.pythonhosted.org/packages/50/ca/44de4e75f8aadc457f0634be3b542815078ded46dca30efb960edeecad6e/pyjwt-2.15.1-py3-none-any.whl"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def guard(text):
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
    entry_fix.verify(page)
    curl = [
        "curl",
        "-q",
        "--noproxy",
        "*",
        "-fsS",
        "--max-time",
        "6",
        "--resolve",
        "lastvn.ru:443:127.0.0.1",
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
    if me.get("telegram_login") is not enabled:
        raise ValueError("OIDC capability mismatch")
    if enabled:
        # Never follow the provider link or print the authorization state.
        for port in (443, 19443):
            origin = "https://lastvn.ru" + (":19443" if port == 19443 else "")
            reply = subprocess.check_output(curl[:-1] + [
                f"lastvn.ru:{port}:127.0.0.1", "-H", "Origin: " + origin,
                "-H", "Content-Type: application/json", "-d",
                json.dumps({"op": "telegram_begin", "origin": origin}), origin + "/account/",
            ])
            check_redirect(json.loads(reply)["url"])
            print("TELEGRAM_REDIRECT_OK", port, "https://lastvn.ru/auth/telegram/callback")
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


def subscription_css(source):
    # Only replace an exact, known stylesheet. Keep all profile logic intact.
    css = (HERE / "guide.css").read_text() + "\n" + (HERE / "personal.css").read_text()
    old, marker, _ = css.partition("\n/* LastVN Glass */")
    if not marker or source.count("\nPORTAL_CSS = ") != 1:
        raise ValueError("VERSION_MISMATCH subscription CSS")
    assignment = "\nPORTAL_CSS = " + repr(css) + "\n"
    previous_js = "\nPORTAL_JS = " + repr(install.subscription_js(False)) + "\n"
    current_js = "\nPORTAL_JS = " + repr(install.subscription_js()) + "\n"
    if source.count("\nPORTAL_JS = ") != 1 or not (previous_js in source or current_js in source):
        raise ValueError("VERSION_MISMATCH subscription JS")
    source = source.replace(previous_js, current_js, 1)
    if assignment in source:
        return source
    glass = css.partition("\n/* LastVN workspace */")[0]
    previous = next((line for variant in (old, glass)
                     if (line := "\nPORTAL_CSS = " + repr(variant) + "\n") in source), "")

    if not previous:
        raise ValueError("VERSION_MISMATCH subscription CSS")
    result = source.replace(previous, assignment, 1)
    compile(result, str(install.SUB), "exec")
    return result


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
            mode = path.stat().st_mode & 0o777 if path == install.SUB else 0o644
            write(path, data, 0o600 if path == SECRET else mode)
        if install.SUB in files:
            subprocess.run(["systemctl", "restart", "lastvn-subscription"], check=True)
        activate()
        for attempt in range(10):
            time.sleep(1)
            try:
                verify(page, enabled)
                if install.SUB in files:
                    subprocess.run(["systemctl", "is-active", "--quiet", "lastvn-subscription"], check=True)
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
    if sys.argv[1:] not in (["check"], ["apply"]):
        sys.exit("check | apply")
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
                COMBINED.get(name),
                "f99ed29e1e4165174b9be14e4c85e007b4e330d5f21a3e48ab3948be5473b600" if name == "index.html" else None,
                "b6ad1cfb8dd6627cdeacfdb86dea4903b9e84ad265024d4c411b30568966a603" if name == "index.html" else None,
            ):
                sys.exit("VERSION_MISMATCH " + name)
        client = input(
            "Telegram Web Login Client ID (Enter = keep existing or skip): "
        ).strip()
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
        if install.SUB.is_file():
            original = install.SUB.read_text()
            try:
                updated = subscription_css(original)
            except ValueError:
                print("SUBSCRIPTION_CSS_SKIPPED unknown version")
            else:
                if updated != original:
                    files[install.SUB] = updated.encode()
                print("SUBSCRIPTION_CSS_OK")
        else:
            print("SUBSCRIPTION_CSS_SKIPPED absent")
        deploy(files, enabled)


if __name__ == "__main__":
    main()
