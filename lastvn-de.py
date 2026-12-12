#!/usr/bin/env python3
"""Run on NL as root. Default mode inventories nodes and stages a private snapshot on DE."""
import fcntl
import hashlib
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing

DE = "root@92.243.74.67"
SSH = ["ssh", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oConnectTimeout=8"]
SERVICE = "lastvn-subscription"
NOTICE = ("16 декабря 2026 года отключим сервер NL. До 15 декабря включительно "
          "добавьте новую личную ссылку LastVN на каждом устройстве. "
          "Если ссылки нет, напишите администратору.")
INVENTORY = """
systemctl list-units --all --no-legend --plain | awk '/^(lastvn|lastos|xray|nginx|wg-quick|mtg|mtproxy)/ {print $1,$3}'
ss -H -lntu | awk '{print $1,$5}' | sort -u
"""
def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)

def snapshot(root, dest):
    for pattern in (
        "usr/local/etc/xray", "var/www/lastvn", "etc/lastos*", "etc/lastvn*",
        "etc/nginx/conf.d/lastvn*", "etc/profile.d/lastos*",
        "usr/local/sbin/last*", "usr/local/bin/last*", "usr/local/lib/last*",
        "etc/systemd/system/last*", "etc/systemd/system/xray.service*",
        "var/lib/lastvn-central-ws",
    ):
        for source in root.glob(pattern):
            target = dest / source.relative_to(root)
            target.parent.mkdir(parents=True, exist_ok=True)
            if source.is_symlink() or source.is_file():
                shutil.copy2(source, target, follow_symlinks=False)
            elif source.is_dir():
                shutil.copytree(source, target, symlinks=True)
    for name in ("var/lib/lastos-limits/usage.db", "var/lib/lastvn-mail/pending.sqlite"):
        if (root / name).is_file():
            target = dest / name
            target.parent.mkdir(parents=True, exist_ok=True)
            with closing(sqlite3.connect((root / name).as_uri()+"?mode=ro", uri=True)) as src:
                with closing(sqlite3.connect(target)) as db:
                    src.backup(db)
                    if db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                        raise ValueError("SQLite check failed")
    tokens = Path("usr/local/etc/xray/lastvn.tokens")
    records = (dest / tokens).read_text().splitlines()
    users, keys = set(), set()
    for line in records:
        if not line.strip():
            continue
        user, key = line.split()
        if user in users or key in keys or not re.fullmatch("[a-f0-9]{32}", key):
            raise ValueError("Invalid or duplicate account")
        users.add(user)
        keys.add(key)
    profiles = Path("var/www/lastvn/sub")
    for item in [tokens, Path("usr/local/etc/xray/config.json")]:
        if (dest / item).is_symlink() or (dest / item).read_bytes() != (root / item).read_bytes():
            raise ValueError("Data changed during snapshot")
    for key in keys:
        item = profiles / key
        if not (dest / item).is_file() or (dest / item).is_symlink():
            raise ValueError("Missing or invalid subscription profile")
        if (dest / item).read_bytes() != (root / item).read_bytes():
            raise ValueError("Profile changed during snapshot")
    print("Accounts:", len(keys), "Profiles:", len(keys))

def stage():
    print("NL", flush=True)
    run("sh","-ec",INVENTORY)
    print("DE", flush=True)
    run(*SSH,DE,"set -e\ntest \"$(cat /etc/lastvn-direct-ws/role)\" = de\n"+INVENTORY+
        "ssh -oBatchMode=yes -oStrictHostKeyChecking=yes -oConnectTimeout=5 root@193.233.250.22 true && echo DE_RU_OK || echo DE_RU_SSH_UNAVAILABLE")
    with tempfile.TemporaryDirectory(dir="/root") as work:
        dest = Path(work)/"snapshot"
        dest.mkdir()
        with open("/run/lock/lastos-admin.lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            snapshot(Path("/"), dest)
        archive = Path(work)/"nl.tar.gz"
        run("tar","-czf",archive,"-C",dest,".")
        digest = hashlib.sha256()
        with archive.open("rb") as file:
            for chunk in iter(lambda:file.read(1048576), b""):
                digest.update(chunk)
            file.seek(0)
            run(*SSH,DE, f"""set -eu
umask 077
dir=$(mktemp -d /root/lastvn-stage.XXXXXXXX)
cd "$dir"
trap 'rm -f nl.part' EXIT
cat > nl.part
echo '{digest.hexdigest()}  nl.part' | sha256sum -c -
tar -tzf nl.part >/dev/null
mv nl.part nl.tar.gz
echo "DE_SNAPSHOT_OK $dir/nl.tar.gz"
""",stdin=file)

def patch(source):
    if NOTICE in source:
        return source
    for old,new in [
        ("<body><main>", '<body><main><section role="status"><h2>Смена ссылки подписки</h2><p>'+NOTICE+
         ' После проверки подключения удалите старую подписку.</p></section>'),
        ('notice = "\\n".join(lines)', 'notice = '+repr(NOTICE)+' + "\\n" + "\\n".join(lines)'),
    ]:
        if source.count(old) != 1:
            raise ValueError("Unexpected subscription version")
        source=source.replace(old,new)
    compile(source,"lastos-subscriptions","exec")
    return source

def announce():
    path=Path("/usr/local/sbin/lastos-subscriptions")
    old=path.read_text()
    new=patch(old)
    if new==old:
        return
    with tempfile.TemporaryDirectory(dir=path.parent) as work:
        tmp=Path(work)/"new"
        tmp.write_text(new)
        shutil.copymode(path,tmp)
        backup=Path(work)/"original"
        os.link(path,backup)
        saved=Path(tempfile.mkdtemp(dir="/root",prefix="lastvn-notice-"))/path.name
        shutil.copy2(path,saved)
        print("Original:",saved)
        os.replace(tmp,path)
        try:
            run("systemctl","restart",SERVICE)
            run("curl","-sS","--retry","4","--retry-all-errors","--max-time","3",
                "--unix-socket","/run/lastvn-subscription/http.sock","http://localhost/","-o","/dev/null")
            run("systemctl","is-active","--quiet",SERVICE)
        except BaseException:
            os.replace(backup,path)
            run("systemctl","restart",SERVICE)
            raise
    print("NL_NOTICE_OK")

if __name__=="__main__":
    os.umask(0o077)
    if os.geteuid() or " 213.108.21.54/" not in subprocess.check_output(["ip","-o","-4","addr"],text=True):
        sys.exit("Run as root on NL only")
    if sys.argv[1:]==[]:
        stage()
    elif sys.argv[1:]==["announce"]:
        with open("/run/lock/lastos-admin.lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            announce()
    else:
        sys.exit("Usage: lastvn-de.py [announce]")
