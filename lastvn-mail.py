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
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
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


POLL_SECONDS = 3
CONFIRM_SECONDS = 120
MOSCOW = timezone(timedelta(hours=3))


@dataclass
class Session:
    first_seen: str
    missing_at: str = ""
    missing_since: float = 0


class Disconnects:
    def __init__(self):
        self.seen = {}

    def interrupted(self):
        # Keep the last known clients, but require a new uninterrupted offline interval.
        for session in self.seen.values():
            session.missing_at = ""
            session.missing_since = 0

    def update(self, users, now, stamp):
        for name in users:
            session = self.seen.get(name)
            if session is None or session.missing_at:
                self.seen[name] = Session(stamp)
        expired = []
        for name, session in list(self.seen.items()):
            if name in users:
                continue
            if not session.missing_at:
                session.missing_at = stamp
                session.missing_since = now
            elif now - session.missing_since >= CONFIRM_SECONDS:
                expired.append((name, session.first_seen, session.missing_at))
                del self.seen[name]
        return expired


def report(nick, stamp, first_seen=None, missing_at=None):
    def local(value):
        return datetime.fromisoformat(value).astimezone(MOSCOW).strftime("%d.%m.%Y %H:%M:%S")

    lines = [f"Клиент «{nick}», сервер в Нидерландах.", "Время московское.", ""]
    if first_seen and missing_at:
        lines.extend([f"{local(first_seen)} — сервер увидел активное соединение.",
                      f"{local(missing_at)} — последнее соединение исчезло."])
    else:
        lines.append("Для этого события сохранилось только время подтверждения.")
    lines.append(f"{local(stamp)} — отключение подтверждено: соединений не было две минуты.")
    return "\n".join(lines)


def prepare_queue(db):
    db.execute("CREATE TABLE IF NOT EXISTS pending(id TEXT PRIMARY KEY, nick TEXT, stamp TEXT)")
    columns = {row[1] for row in db.execute("PRAGMA table_info(pending)")}
    for name in ("first_seen", "missing_at"):
        if name not in columns:
            db.execute(f"ALTER TABLE pending ADD COLUMN {name} TEXT")
    db.commit()


def deliver(cfg):
    with sqlite3.connect(DB) as db:
        while True:
            row = db.execute("SELECT id, nick, stamp, first_seen, missing_at FROM pending ORDER BY rowid LIMIT 1").fetchone()
            if row:
                identifier, nick, stamp, first_seen, missing_at = row
                try:
                    send(cfg, "LastVN — клиент отключился: " + nick,
                         report(nick, stamp, first_seen, missing_at), identifier)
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
        prepare_queue(db)
        worker = threading.Thread(target=deliver, args=(cfg,), daemon=True)
        worker.start()
        polling_error = False
        epoch = None
        state = Disconnects()
        while worker.is_alive():
            started = time.monotonic()
            try:
                generation = subprocess.check_output(["systemctl", "show", "xray", "-p", "InvocationID", "--value"],
                                                     text=True, timeout=5).strip()
                if not generation:
                    raise ValueError("Xray inactive")
                if generation != epoch:
                    epoch, state = generation, Disconnects()
                users = online(cfg["api"])
                if polling_error:
                    print("Опрос Xray восстановлен.", flush=True)
                    polling_error = False
                stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
                with db:
                    for nick, first_seen, missing_at in state.update(users, time.monotonic(), stamp):
                        db.execute("INSERT INTO pending(id,nick,stamp,first_seen,missing_at) VALUES(?,?,?,?,?)",
                                   (make_msgid(), nick, stamp, first_seen, missing_at))
            except (subprocess.SubprocessError, OSError, ValueError) as exc:
                if not polling_error:
                    print("Не удалось опросить Xray:", type(exc).__name__, file=sys.stderr, flush=True)
                polling_error = True
                state.interrupted()
            time.sleep(max(0.1, POLL_SECONDS - (time.monotonic() - started)))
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


def install(mail, new_password=False):
    if os.geteuid():
        raise ValueError("Run as root")
    if not re.fullmatch(r"[A-Za-z0-9_.+-]+@yandex\.ru", mail):
        raise ValueError("Expected a Yandex email address")
    orig = CONFIG.read_bytes()
    config = json.loads(orig)
    address = configure(config)
    saved = MAIL / "smtp.json"
    cfg = json.loads(saved.read_bytes()) if saved.is_file() else {}
    if new_password or cfg.get("mail") != mail or not cfg.get("password"):
        cfg = {"mail": mail, "password": getpass.getpass("Пароль приложения Яндекса (для Почты): ")}
        with connect(cfg):
            pass
    cfg["api"] = address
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


def status():
    service = subprocess.run(["systemctl", "is-active", UNIT.name], capture_output=True, text=True)
    print("Служба уведомлений:", service.stdout.strip() or "неизвестно", flush=True)
    if DB.is_file():
        with sqlite3.connect(f"file:{DB}?mode=ro", uri=True) as db:
            count, = db.execute("SELECT COUNT(*) FROM pending").fetchone()
        print("Писем в очереди:", count, flush=True)
    names = online(read_cfg()["api"])
    print("Сейчас Xray видит ключи:", ", ".join(sorted(names)) or "нет активных", flush=True)


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="action",required=True)
    installer = commands.add_parser("install")
    installer.add_argument("mail")
    installer.add_argument("--new-password", action="store_true")
    commands.add_parser("test")
    commands.add_parser("watch")
    commands.add_parser("status")
    args = parser.parse_args()
    if args.action == "install":
        install(args.mail, args.new_password)
    elif args.action == "status":
        status()
    elif args.action == "test":
        now = datetime.now(timezone.utc)
        example = report("Пример", now.isoformat(), (now-timedelta(minutes=12)).isoformat(),
                         (now-timedelta(minutes=2)).isoformat())
        send(read_cfg(), "LastVN — тестовое письмо", "Пример отчёта с вымышленными событиями.\n\n" + example, make_msgid())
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
