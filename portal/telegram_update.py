"""Update only the DE portal and Telegram client behind the RU ingress."""
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import login_fix as fix

PREVIOUS = {
    "index.html": "d40206147ed69b64f2b71a04bee43fa6d8959652400861bf68a8dd3fc7794082",
    "oidc.py": "e1f06d6437881f7e734a2368a94582f9e7c7c7004c98a696434268fa256a15b5",
}


def verify(page):
    base = ["curl", "-q", "--noproxy", "*", "-fsS", "--max-time", "8",
            "--resolve", "lastvn.ru:443:193.233.250.22"]
    origin = "https://lastvn.ru"
    if subprocess.check_output(base + [origin + "/"]) != page:
        raise ValueError("Unexpected portal at RU ingress")
    response = subprocess.check_output(base + [
        "-H", "Origin: " + origin, "-H", "Content-Type: application/json",
        "-d", json.dumps({"op": "telegram_begin", "origin": origin}),
        origin + "/account/",
    ])
    fix.check_redirect(json.loads(response)["url"])
    status = subprocess.check_output(base + ["-o", "/dev/null", "-w", "%{http_code}",
                                             origin + "/auth/telegram/callback"])
    if status != b"303":
        raise ValueError("Callback unavailable")


def update(files):
    old = {}
    for path, content in files.items():
        if path.is_symlink() or path.parent.is_symlink():
            raise ValueError("Unexpected symlink")
        data = path.read_bytes()
        if data != content:
            if fix.digest(data) != PREVIOUS[path.name]:
                raise ValueError("Unknown version: " + path.name)
            old[path] = (data, path.stat().st_mode & 0o777)
    restart = ["systemctl", "restart", "lastvn-portal"]
    page = files[fix.APP / "index.html"]
    if not old:
        verify(page)
        return
    verify((fix.APP / "index.html").read_bytes())
    changed = []
    try:
        for path, (data, mode) in old.items():
            if path.read_bytes() != data:
                raise ValueError("Concurrent change")
            fix.write(path, files[path], mode)
            changed.append(path)
        subprocess.run(restart, check=True)
        for attempt in range(3):
            try:
                verify(page)
                return
            except (subprocess.CalledProcessError, ValueError, KeyError):
                if attempt == 2:
                    raise
                time.sleep(2)
    except BaseException:
        for path in reversed(changed):
            if path.read_bytes() == files[path]:
                fix.write(path, *old[path])
        if changed:
            subprocess.run(restart, check=True)
        raise


if __name__ == "__main__":
    if os.geteuid() or not Path("/etc/lastvn-central-de").is_file() or not Path("/run/lastvn-portal/http.sock").is_socket():
        sys.exit("DE_PORTAL_REQUIRED")
    subprocess.run([sys.executable, "-IB", str(fix.HERE / "build.py")], check=True)
    page = (fix.HERE / "index.html").read_bytes()
    if fix.digest(page) != fix.PAGE:
        sys.exit("BUILD_MISMATCH")
    client = (fix.HERE.parent / "control/oidc.py").read_bytes()
    compile(client, "oidc.py", "exec")
    with open("/run/lock/lastos-admin.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        update({fix.APP / "oidc.py": client, fix.APP / "index.html": page})
    print("TELEGRAM_START_AND_CALLBACK_OK")
