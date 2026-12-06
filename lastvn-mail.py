#!/usr/bin/env python3
"""LastVN disconnect notifications for the Netherlands VPS."""
import argparse
import getpass
import json
import os
import re
import smtplib
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path

XRAY = "/usr/local/bin/xray"
CONFIG = Path("/usr/local/etc/xray/config.json")
MAIL = Path("/etc/lastvn-mail")
COMMAND = Path("/usr/local/sbin/lastvn-mail")
UNIT = Path("/etc/systemd/system/lastvn-mail.service")
DB = Path("/var/lib/lastvn-mail/pending.sqlite")
UNIT_TEXT = """[Unit]
Description=LastVN client disconnect notifications
After=xray.service network-online.target
Wants=network-online.target

[Service]
DynamicUser=yes
StateDirectory=lastvn-mail
StateDirectoryMode=0700
LoadCredential=smtp.json:/etc/lastvn-mail/smtp.json
ExecStart=/usr/local/sbin/lastvn-mail watch
Restart=on-failure
RestartSec=10
NoNewPrivileges=yes
ProtectHome=yes
ProtectSystem=strict
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
"""


def connect(cfg):
    smtp = smtplib.SMTP_SSL("smtp.yandex.ru", 465, timeout=15, context=ssl.create_default_context())
    try:
        smtp.login(cfg["mail"], cfg["password"])
    except BaseException:
        smtp.close()
        raise
    return smtp


def send(cfg, subject, body, message_id):
    message = EmailMessage()
    message["From"] = message["To"] = cfg["mail"]
    message["Subject"] = subject
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = message_id
    message.set_content(body)
    with connect(cfg) as smtp:
        smtp.send_message(message)


def read_cfg():
    directory = Path(os.environ.get("CREDENTIALS_DIRECTORY", MAIL))
    return json.loads((directory / "smtp.json").read_bytes())


def online(address):
    raw = subprocess.check_output([XRAY, "api", "statsgetallonlineusers", "--server="+address,
                                   "--timeout=3"], timeout=5, stderr=subprocess.DEVNULL)
    names = json.loads(raw).get("users", [])
    if not isinstance(names, list):
        raise ValueError("Unexpected Xray stats response")
    found = set()
    for name in names:
        if not isinstance(name, str) or not name.startswith("user>>>") or not name.endswith(">>>online"):
            raise ValueError("Unexpected Xray online identifier")
        found.add(name[7:-9])
    return found


class Disconnects:
    def __init__(self):
        self.seen = {}

    def update(self, users, now):
        for name in users:
            self.seen[name] = None
        expired = []
        for name, since in list(self.seen.items()):
            if name in users:
                continue
            if since is None:
                self.seen[name] = now
            elif now - since >= 120:
                expired.append(name)
                del self.seen[name]
        return expired


def deliver(cfg):
    with sqlite3.connect(DB) as db:
        while True:
            row = db.execute("SELECT id, nick, stamp FROM pending ORDER BY rowid LIMIT 1").fetchone()
            if row:
                identifier, nick, stamp = row
                try:
                    send(cfg, "LastVN — клиент отключился: " + nick,
                         f"Клиент: {nick}\nСервер: NL\nОтключение подтверждено: {stamp}\n"
                         "Xray не видит активных соединений этого ключа минимум две минуты.", identifier)
                except (OSError, smtplib.SMTPException) as exc:
                    print("SMTP retry in 5 minutes:", type(exc).__name__, file=sys.stderr, flush=True)
                    time.sleep(300)
                    continue
                with db:
                    db.execute("DELETE FROM pending WHERE id=?", (identifier,))
            else:
                time.sleep(10)


def watch():
    cfg = read_cfg()
    with sqlite3.connect(DB) as db:
        db.execute("CREATE TABLE IF NOT EXISTS pending(id TEXT PRIMARY KEY, nick TEXT, stamp TEXT)")
        worker = threading.Thread(target=deliver, args=(cfg,), daemon=True)
        worker.start()
        epoch = None
        state = Disconnects()
        while worker.is_alive():
            try:
                generation = subprocess.check_output(["systemctl", "show", "xray", "-p", "InvocationID", "--value"],
                                                     text=True, timeout=5).strip()
                if not generation:
                    raise ValueError("Xray inactive")
                if generation != epoch:
                    epoch, state = generation, Disconnects()
                users = online(cfg["api"])
                stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
                with db:
                    for nick in state.update(users, time.monotonic()):
                        db.execute("INSERT INTO pending VALUES(?,?,?)", (make_msgid(), nick, stamp))
            except (subprocess.SubprocessError, OSError, ValueError):
                state = Disconnects()
            time.sleep(30)
        raise RuntimeError("Mail worker stopped")


def write(path, data, mode, owner=None):
    if isinstance(data, str):
        data = data.encode()
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
    try:
        tmp.write_bytes(data)
        if owner:
            os.chown(tmp, *owner)
        tmp.chmod(mode)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def configure(config):
    api = config.setdefault("api", {"tag":"lastvn-mail-api", "listen":"127.0.0.1:19085", "services":[]})
    if not re.fullmatch(r"127\.0\.0\.1:[0-9]+", api.get("listen","")):
        raise ValueError("Existing Xray API requires a separate compatibility check")
    if "StatsService" not in api["services"]:
        api["services"].append("StatsService")
    config.setdefault("stats", {})
    levels = config.setdefault("policy", {}).setdefault("levels", {})
    clients = [client for inbound in config["inbounds"] if inbound.get("protocol") == "vless"
               for client in inbound["settings"].get("clients", [])]
    for level in {"0", *(str(user.get("level", 0)) for user in clients)}:
        levels.setdefault(level, {})["statsUserOnline"] = True
    return api["listen"]


def install(mail):
    if os.geteuid():
        raise ValueError("Run as root")
    if not re.fullmatch(r"[A-Za-z0-9_.+-]+@yandex\.ru", mail):
        raise ValueError("Expected a Yandex email address")
    orig = CONFIG.read_bytes()
    config = json.loads(orig)
    address = configure(config)
    cfg = {"mail":mail,"api":address,"password":getpass.getpass("Пароль приложения Яндекса (для Почты): ")}
    with connect(cfg):
        pass
    with tempfile.NamedTemporaryFile(mode="w",suffix=".json") as tmp:
        json.dump(config,tmp)
        tmp.flush()
        subprocess.run([XRAY,"run","-test","-c",tmp.name],check=True)
    MAIL.mkdir(mode=0o700, exist_ok=True)
    changed = config != json.loads(orig)
    st = CONFIG.stat()
    if changed:
        write(CONFIG, json.dumps(config,indent=2)+"\n",st.st_mode & 0o777,(st.st_uid, st.st_gid))
    try:
        if changed:
            subprocess.run(["systemctl","restart","xray"],check=True)
        for i in range(10):
            try:
                online(address)
                break
            except (OSError, subprocess.SubprocessError, ValueError):
                if i == 9:
                    raise
                time.sleep(.5)
    except BaseException:
        if changed:
            write(CONFIG,orig,st.st_mode & 0o777,(st.st_uid,st.st_gid))
            subprocess.run(["systemctl","restart","xray"])
        raise
    write(MAIL / "smtp.json",json.dumps(cfg),0o600)
    write(COMMAND,Path(__file__).read_bytes(),0o755)
    write(UNIT,UNIT_TEXT,0o644)
    for args in (["daemon-reload"],["enable",UNIT.name],["restart",UNIT.name],["is-active","--quiet",UNIT.name]):
        subprocess.run(["systemctl",*args],check=True)
    print("LastVN mail OK")


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="action",required=True)
    commands.add_parser("install").add_argument("mail")
    commands.add_parser("test")
    commands.add_parser("watch")
    args = parser.parse_args()
    if args.action == "install":
        install(args.mail)
    elif args.action == "test":
        send(read_cfg(),"LastVN — тестовое письмо","Проверка уведомлений с нидерландского VPS LastVN.",make_msgid())
        print("Яндекс SMTP принял тестовое письмо.")
    else:
        watch()


if __name__ == "__main__":
    try:
        main()
    except smtplib.SMTPAuthenticationError:
        sys.exit("Яндекс отклонил авторизацию. Проверь пароль приложения и доступ по SMTP.")
    except (OSError, ValueError, subprocess.SubprocessError, smtplib.SMTPException) as error:
        sys.exit(str(error))
